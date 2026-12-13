// Copyright 2026 rogg Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A second connection from the peer while `conn` is in use.
//!
//! What we do when the peer connects to us, by our state:
//!
//! | Our state                                       | New connection                                     |
//! |-------------------------------------------------|----------------------------------------------------|
//! | Idle                                            | start the session on it                            |
//! | Idle, auto-restart off or manually stopped      | close it                                           |
//! | Connect or Active, no connection yet            | run the session on it                              |
//! | Connect, Active or OpenSent, using our own dial | wait: both sides dialed, the peer's OPEN picks one |
//! | OpenConfirm, or a connection already waiting    | close it                                           |
//! | Established, no graceful restart                | close it with a Cease                              |
//! | Established, graceful restart                   | send our OPEN, wait: the peer may have restarted   |
//!
//! A held connection ends with the first of:
//! - Collision: the peer's OPEN on either connection. The connection dialed by
//!   the side with the higher BGP ID wins (RFC 4271 Section 6.8, RFC 6286).
//! - GR restart: the peer's OPEN, then KEEPALIVE, on it. It replaces the
//!   session without NOTIFICATION, so routes are kept (RFC 4724). The losing
//!   side of a simultaneous dial closes its connection before that.
//! - `conn` closes or the dial ends: a held collision takes over. A GR restart
//!   is dropped with the session.
//! - Anything else on the held connection: it is dropped.

use super::fsm::{BgpState, FsmEvent};
use super::messages::extract_capabilities;
use super::{Peer, TcpConnection};
use crate::bgp::log::{debug, error, info};
use crate::bgp::metrics;
use crate::bgp::types::PeerDownReason;
use crate::bgp::wire::msg::{BgpMessage, Message, PRE_OPEN_FORMAT};
use crate::bgp::wire::msg_keepalive::KeepaliveMessage;
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::utils::ParserError;
use crate::telemetry::Unit;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// A connection held next to `conn`.
pub(super) enum PendingConn {
    /// Accepted while `conn` is dialed and before OpenConfirm.
    Collision(TcpConnection),
    /// Accepted while Established with GR. `open` is the peer's OPEN on it.
    GrRestart {
        conn: TcpConnection,
        open: Option<OpenMessage>,
    },
}

impl PendingConn {
    pub(super) fn conn_mut(&mut self) -> &mut TcpConnection {
        match self {
            PendingConn::Collision(conn) | PendingConn::GrRestart { conn, .. } => conn,
        }
    }
}

impl Peer {
    /// An inbound connection was forwarded by the server. Returns true if the
    /// state changed and the caller's state loop must re-enter the run loop.
    pub(super) async fn on_conn_accepted(
        &mut self,
        tcp_tx: OwnedWriteHalf,
        tcp_rx: OwnedReadHalf,
    ) -> bool {
        match self.fsm.state() {
            BgpState::Idle => {
                let auto_restart = self.get_idle_hold_time().is_some() && !self.manually_stopped;
                if !auto_restart {
                    // RFC 4271 8.2.2: refuse inbound while held down
                    // (admin down, manual stop, auto-start disabled)
                    debug!(peer_ip = %self.addr, "connection refused in Idle state");
                    return false;
                }
                // Deviation from RFC 4271 8.2.2 (refuse all inbound in
                // Idle): the peer's dial triggers the auto-restart early
                // instead of being refused for the rest of the idle hold.
                debug!(peer_ip = %self.addr, "accepting connection in Idle, restarting");
                self.conn = Some(TcpConnection::new(tcp_tx, tcp_rx));
                self.conn_dialed = false;
                let event = if self.config.passive_mode {
                    FsmEvent::AutomaticStartPassive
                } else {
                    FsmEvent::AutomaticStart
                };
                self.try_process_event(&event).await;
                true
            }
            BgpState::Connect | BgpState::Active if self.conn.is_none() => {
                debug!(peer_ip = %self.addr, "TcpConnectionAccepted");
                self.conn = Some(TcpConnection::new(tcp_tx, tcp_rx));
                self.conn_dialed = false;
                self.connection_ready().await;
                true
            }
            BgpState::Connect | BgpState::Active | BgpState::OpenSent
                if self.conn_dialed && self.conn_pending.is_none() =>
            {
                self.hold_collision(tcp_tx, tcp_rx);
                false
            }
            BgpState::Connect | BgpState::Active | BgpState::OpenSent | BgpState::OpenConfirm => {
                debug!(peer_ip = %self.addr, "dropping accepted connection");
                false
            }
            BgpState::Established => {
                let gr_negotiated = self
                    .capabilities
                    .graceful_restart
                    .as_ref()
                    .is_some_and(|gr| !gr.afi_safi_list.is_empty());
                if gr_negotiated {
                    self.hold_gr_restart(tcp_tx, tcp_rx).await;
                } else {
                    info!(peer_ip = %self.addr, "rejecting connection: session established without GR");
                    Self::reject_connection(tcp_tx, tcp_rx);
                }
                false
            }
        }
    }

    /// Hold an accepted connection as a collision.
    pub(super) fn hold_collision(&mut self, tcp_tx: OwnedWriteHalf, tcp_rx: OwnedReadHalf) {
        debug!(peer_ip = %self.addr, "collision: holding accepted connection");
        self.collision_event(metrics::COLLISION_DETECTED_COUNT);
        self.conn_pending = Some(PendingConn::Collision(TcpConnection::new(tcp_tx, tcp_rx)));
    }

    /// Hold an accepted connection as a possible GR restart and send our OPEN
    /// on it. It replaces one already held.
    async fn hold_gr_restart(&mut self, tcp_tx: OwnedWriteHalf, tcp_rx: OwnedReadHalf) {
        info!(peer_ip = %self.addr, "GR reconnection: holding new connection");
        let mut conn = TcpConnection::new(tcp_tx, tcp_rx);
        let open = self.build_open_message();
        if let Err(e) = conn.tx.write_all(&open.serialize()).await {
            debug!(peer_ip = %self.addr, error = %e, "dropping new connection: OPEN not sent");
            return;
        }
        self.statistics.open_sent += 1;
        conn.sent_open = Some(open);
        self.conn_pending = Some(PendingConn::GrRestart { conn, open: None });
    }

    /// True if a collision is held.
    pub(super) fn collision_held(&self) -> bool {
        matches!(self.conn_pending, Some(PendingConn::Collision(_)))
    }

    /// The peer's OPEN arrived on `conn` while a collision is held. Returns
    /// true if `conn` lost: the OPEN is discarded and we continue on the held
    /// connection.
    pub(super) async fn on_conn_open(&mut self, open: &OpenMessage) -> bool {
        if !self.collision_held() {
            return false;
        }
        if self.local_wins_collision(open) {
            self.drop_collision_dialed_wins();
            return false;
        }
        self.collision_lost(None).await;
        true
    }

    /// A message, error or close on the held connection. Returns true if we
    /// continued on it in place of an Established session.
    pub(super) async fn on_pending_msg(
        &mut self,
        result: Option<Result<Vec<u8>, ParserError>>,
    ) -> bool {
        let message = match &result {
            Some(Ok(bytes)) => Self::parse_bgp_message(bytes, PRE_OPEN_FORMAT, &[]).ok(),
            _ => None,
        };
        match message {
            Some(BgpMessage::Open(open)) => match self.conn_pending {
                Some(PendingConn::Collision(_)) => {
                    if self.local_wins_collision(&open) {
                        self.drop_collision_dialed_wins();
                    } else {
                        self.collision_lost(Some(open)).await;
                    }
                    return false;
                }
                Some(PendingConn::GrRestart {
                    open: ref mut held @ None,
                    ..
                }) => {
                    *held = Some(open);
                    return false;
                }
                _ => {}
            },
            Some(BgpMessage::Keepalive(_))
                if matches!(
                    self.conn_pending,
                    Some(PendingConn::GrRestart { open: Some(_), .. })
                ) =>
            {
                self.gr_restart_complete().await;
                return true;
            }
            _ => {}
        }
        if self.collision_held() {
            self.collision_event(metrics::COLLISION_CANDIDATE_DROPPED_COUNT);
        }
        info!(peer_ip = %self.addr, "dropping held connection: unexpected message or close");
        self.conn_pending = None;
        false
    }

    /// `conn` closed or failed. Returns true if we continue on a held
    /// collision.
    pub(super) async fn on_conn_lost(&mut self) -> bool {
        let Some(PendingConn::Collision(conn)) = self.conn_pending.take() else {
            return false;
        };
        info!(peer_ip = %self.addr, "dialed connection lost, promoting accepted connection");
        self.continue_on(conn, vec![]).await;
        true
    }

    /// Our dial failed or timed out: continue on a held collision, or process
    /// `event`.
    pub(super) async fn on_dial_ended(&mut self, event: FsmEvent) {
        match self.conn_pending.take() {
            Some(PendingConn::Collision(conn)) => {
                info!(peer_ip = %self.addr, "dial did not complete, using accepted connection");
                self.continue_on(conn, vec![]).await;
            }
            _ => self.try_process_event(&event).await,
        }
    }

    /// RFC 4271 6.8 / RFC 6286 2.3: true if the connection we dialed wins the
    /// collision. Higher BGP Identifier wins; on equal IDs, higher AS wins.
    pub(super) fn local_wins_collision(&self, open: &OpenMessage) -> bool {
        let local_id = u32::from(self.local_config.bgp_id);
        let remote_id = open.bgp_identifier;
        if local_id != remote_id {
            return local_id > remote_id;
        }
        let remote_asn = extract_capabilities(open)
            .four_octet_asn
            .unwrap_or(open.asn);
        self.local_config.asn > remote_asn
    }

    /// The dialed connection won the collision: drop the held one silently.
    fn drop_collision_dialed_wins(&mut self) {
        info!(peer_ip = %self.addr, "collision: dialed connection wins, dropping accepted connection");
        self.collision_event(metrics::COLLISION_DIALED_WINS_COUNT);
        self.conn_pending = None;
    }

    /// The held connection won the collision: close `conn` and continue on
    /// the held one. `open` is the peer's OPEN if it arrived there.
    async fn collision_lost(&mut self, open: Option<OpenMessage>) {
        let Some(PendingConn::Collision(conn)) = self.conn_pending.take() else {
            return;
        };
        info!(peer_ip = %self.addr, "collision: accepted connection wins, closing dialed connection");
        self.collision_event(metrics::COLLISION_ACCEPTED_WINS_COUNT);
        if !self.fsm.timers.delay_open_timer_running() {
            // An OPEN went out on `conn`. With DelayOpen none did, so it
            // closes silently.
            let notif = NotificationMessage::new(
                BgpError::Cease(CeaseSubcode::ConnectionCollisionResolution),
                vec![],
            );
            let _ = self.send_notification(notif).await;
        }
        let received = open.map(BgpMessage::Open).into_iter().collect();
        self.continue_on(conn, received).await;
    }

    /// The peer finished OPEN + KEEPALIVE on the held GR restart: drop the
    /// session without NOTIFICATION and continue on it.
    async fn gr_restart_complete(&mut self) {
        let Some(PendingConn::GrRestart {
            conn,
            open: Some(open),
        }) = self.conn_pending.take()
        else {
            return;
        };
        info!(peer_ip = %self.addr, "GR reconnection: adopting new connection");
        self.disconnect(false, PeerDownReason::RemoteNoNotification);
        // Established + TcpConnectionConfirmed with GR -> Connect
        self.try_process_event(&FsmEvent::TcpConnectionConfirmed)
            .await;
        let received = vec![
            BgpMessage::Open(open),
            BgpMessage::Keepalive(KeepaliveMessage {}),
        ];
        self.continue_on(conn, received).await;
    }

    /// Make `conn` the session's connection, start the handshake on it as if
    /// it just connected, then replay what the peer already sent on it.
    async fn continue_on(&mut self, conn: TcpConnection, received: Vec<BgpMessage>) {
        self.conn = Some(conn);
        self.conn_dialed = false;
        if self.fsm.state() == BgpState::OpenSent {
            if let Err(e) = self.send_open().await {
                error!(peer_ip = %self.addr, error = %e, "failed to send OPEN on new connection");
                self.disconnect(
                    true,
                    PeerDownReason::LocalNoNotification(FsmEvent::TcpConnectionFails),
                );
                return;
            }
        } else {
            self.fsm.timers.stop_delay_open_timer();
            self.connection_ready().await;
        }
        for message in received {
            if self.conn.is_none() {
                return;
            }
            let result = match message {
                BgpMessage::Open(open) if self.fsm.timers.delay_open_timer_running() => {
                    self.process_delay_open(open).await;
                    Ok(())
                }
                message => self.handle_received_message(message).await,
            };
            if let Err(e) = result {
                error!(peer_ip = %self.addr, error = %e, "error processing message on new connection");
                self.disconnect(true, PeerDownReason::RemoteNoNotification);
                return;
            }
        }
    }

    /// Reject an accepted connection: send Cease/ConnectionRejected and close.
    /// Runs in a background task to avoid blocking the peer loop on the write.
    pub(super) fn reject_connection(mut tcp_tx: OwnedWriteHalf, tcp_rx: OwnedReadHalf) {
        tokio::spawn(async move {
            let notif =
                NotificationMessage::new(BgpError::Cease(CeaseSubcode::ConnectionRejected), vec![]);
            let _ = tcp_tx.write_all(&notif.serialize()).await;
            drop(tcp_rx);
        });
    }

    /// Emit a collision handling metric (RFC 4271 6.8).
    fn collision_event(&self, name: &str) {
        self.metric(
            name,
            1,
            Unit::Count,
            &[("Peer", &self.addr)],
            &[&["Peer"]],
            &[],
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::bgp::peer::fsm::BgpState;
    use crate::bgp::peer::states::tests::create_test_peer_with_state;
    use crate::bgp::wire::msg_open::OpenMessage;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn test_local_wins_collision() {
        // Local: bgp_id 1.1.1.1, asn 65000 (from create_test_peer_with_state)
        // (name, remote_bgp_id, remote_asn, local_wins)
        let cases = vec![
            ("higher remote id", Ipv4Addr::new(2, 2, 2, 2), 65001, false),
            ("lower remote id", Ipv4Addr::new(0, 0, 0, 1), 65001, true),
            // RFC 6286: equal IDs tie-break on AS
            (
                "equal id, higher remote asn",
                Ipv4Addr::new(1, 1, 1, 1),
                65001,
                false,
            ),
            (
                "equal id, lower remote asn",
                Ipv4Addr::new(1, 1, 1, 1),
                64999,
                true,
            ),
            (
                "equal id, equal asn",
                Ipv4Addr::new(1, 1, 1, 1),
                65000,
                false,
            ),
        ];

        for (name, remote_id, remote_asn, expected) in cases {
            let peer = create_test_peer_with_state(BgpState::OpenSent).await;
            let open = OpenMessage::new(remote_asn, 180, u32::from(remote_id));
            assert_eq!(peer.local_wins_collision(&open), expected, "{}", name);
        }
    }
}
