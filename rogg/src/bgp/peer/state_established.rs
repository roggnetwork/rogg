// Copyright 2025 bgpgg Authors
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

use super::fsm::{BgpState, FsmEvent};
use super::{Peer, PeerError, PeerOp, QueuedMessage};
use crate::bgp::log::{debug, error, info, warn};
use crate::bgp::metrics;
use crate::bgp::types::PeerDownReason;
use crate::bgp::wire::msg::Message;
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_route_refresh::{RouteRefreshMessage, RouteRefreshSubtype};
use crate::bgp::wire::multiprotocol::AfiSafi;
use crate::telemetry::Unit;
use std::time::{Duration, Instant};

impl Peer {
    /// Handle Established state transitions.
    pub(super) async fn handle_established_transitions(
        &mut self,
        new_state: BgpState,
        event: &FsmEvent,
    ) -> Result<(), PeerError> {
        match (new_state, event) {
            // RFC 4271 8.2.2: ManualStop in session states
            (BgpState::Idle, FsmEvent::ManualStop) => {
                self.handle_manual_stop().await?;
            }

            // RFC 4271 Event 8: AutomaticStop in session states
            (BgpState::Idle, FsmEvent::AutomaticStop(ref subcode)) => {
                return self.handle_automatic_stop(subcode).await;
            }

            // RFC 4271 Event 10: HoldTimer_Expires in session states
            (BgpState::Idle, FsmEvent::HoldTimerExpires) => {
                self.handle_hold_timer_expires().await?;
            }

            (BgpState::Idle, FsmEvent::BgpUpdateMsgErr(ref notif)) => {
                self.handle_bgp_message_error(notif, true).await?;
                return Err(PeerError::UpdateError);
            }

            // RFC 4271 8.2.2: TcpConnectionFails in Established -> Idle
            (BgpState::Idle, FsmEvent::TcpConnectionFails) => {
                self.transition_to_idle_on_error(PeerDownReason::RemoteNoNotification);
            }

            // RFC 4271 8.2.2: NotifMsg in Established -> Idle
            (BgpState::Idle, FsmEvent::NotifMsg(ref notif))
            | (BgpState::Idle, FsmEvent::NotifMsgVerErr(ref notif)) => {
                self.transition_to_idle_on_error(PeerDownReason::RemoteNotification(notif.clone()));
            }

            (BgpState::Established, FsmEvent::KeepaliveTimerExpires) => {
                self.send_keepalive()?;
            }

            (BgpState::Established, FsmEvent::BgpKeepaliveReceived)
            | (BgpState::Established, FsmEvent::BgpUpdateReceived) => {
                self.fsm.timers.reset_hold_timer();
                if let Some(established_at) = self.established_at {
                    let stability_threshold = self.fsm.timers.hold_time;
                    if established_at.elapsed() >= stability_threshold
                        && self.consecutive_down_count > 0
                    {
                        self.consecutive_down_count = 0;
                        debug!(peer_ip = %self.addr,
                            "reset damping counter after stable connection");
                    }
                }
            }

            // RFC 4271 8.2.2: FSM errors - Events 9, 12-13, 20-22 -> send FSM error NOTIFICATION
            (BgpState::Idle, FsmEvent::ConnectRetryTimerExpires)
            | (BgpState::Idle, FsmEvent::DelayOpenTimerExpires)
            | (BgpState::Idle, FsmEvent::IdleHoldTimerExpires)
            | (BgpState::Idle, FsmEvent::BgpOpenWithDelayOpenTimer(_))
            | (BgpState::Idle, FsmEvent::BgpHeaderErr(_))
            | (BgpState::Idle, FsmEvent::BgpOpenMsgErr(_)) => {
                return self.handle_fsm_error(true).await;
            }

            _ => {}
        }
        Ok(())
    }

    /// Send the queue if MRAI allows. Returns false if the session went down.
    fn send_queue_if_mrai_open(&mut self) -> bool {
        let mrai_open = self
            .last_update_sent
            .is_none_or(|sent| sent.elapsed() >= self.mrai_interval);
        if !mrai_open || self.send_queue.is_empty() {
            return true;
        }
        if let Err(e) = self.flush_send_queue() {
            error!(peer_ip = %self.addr, error = %e, "failed to send queued messages");
            self.disconnect(
                true,
                PeerDownReason::LocalNoNotification(FsmEvent::BgpUpdateReceived),
            );
            return false;
        }
        true
    }

    /// Handle Established state with MRAI rate limiting (RFC 4271 9.2.1.1)
    /// Returns true if shutdown requested.
    pub(super) async fn handle_established(&mut self) -> bool {
        let peer_ip = self.addr;

        // Timer interval for hold/keepalive checks
        let mut timer_interval = tokio::time::interval(Duration::from_millis(500));
        // Flush interval for coalescing route updates to the server
        let mut flush_interval = tokio::time::interval(Duration::from_millis(10));
        flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let route_update_permits = self.route_update_permits.clone();

        loop {
            let has_pending_routes = self.pending_route_count() > 0;
            // Stop reading while the server is behind on our route updates.
            let no_route_update_permit = self.no_route_update_permit();
            let conn = match self.conn.as_mut() {
                Some(c) => c,
                None => {
                    // Connection lost, transition back to Idle
                    self.try_process_event(&FsmEvent::TcpConnectionFails).await;
                    return false;
                }
            };

            let pending_rx = self.conn_pending.as_mut().map(|p| &mut p.conn_mut().msg_rx);

            // RFC 4271 Section 9.2.1.1: send the queue once MRAI allows
            let next_send_time = if !self.send_queue.is_empty() {
                Some(
                    self.last_update_sent
                        .map_or_else(Instant::now, |t| t + self.mrai_interval),
                )
            } else {
                None
            };

            let sleep_future = match next_send_time {
                Some(instant) => tokio::time::sleep_until(instant.into()),
                None => tokio::time::sleep(Duration::from_secs(u64::MAX / 2)),
            };

            tokio::select! {
                result = conn.msg_rx.recv(), if !no_route_update_permit => {
                    match result {
                        Some(Ok(bytes)) => {
                            let format = self.capabilities.receive_format(self.session_type);
                            match Self::parse_bgp_message(&bytes, format, self.skip_attrs()) {
                                Ok(message) => {
                                    if let Err(e) = self.handle_received_message(message).await {
                                        error!(peer_ip = %peer_ip, error = %e, "error processing message");
                                        self.disconnect(true, PeerDownReason::RemoteNoNotification);
                                        return false;
                                    }

                                    // Don't wait for the flush timer under heavy load
                                    if self.pending_route_count() >= self.route_flush_watermark {
                                        self.flush_pending_routes();
                                    }
                                }
                                Err(e) => {
                                    // Parse error - convert to NOTIFICATION if possible
                                    error!(peer_ip = %peer_ip, error = ?e, "error parsing message");
                                    if let Some(notif) = NotificationMessage::from_parser_error(&e) {
                                        let _ = self.send_notification(notif.clone());
                                        self.disconnect(true, PeerDownReason::LocalNotification(notif));
                                    } else {
                                        self.disconnect(true, PeerDownReason::RemoteNoNotification);
                                    }
                                    return false;
                                }
                            }
                        }
                        Some(Err(e)) => {
                            // Header validation error from read task
                            error!(peer_ip = %peer_ip, error = ?e, "error reading message");
                            if let Some(notif) = NotificationMessage::from_parser_error(&e) {
                                let _ = self.send_notification(notif.clone());
                                self.disconnect(true, PeerDownReason::LocalNotification(notif));
                            } else {
                                self.disconnect(true, PeerDownReason::RemoteNoNotification);
                            }
                            return false;
                        }
                        None => {
                            // Read task exited without error - connection failure
                            error!(peer_ip = %peer_ip, "read task exited unexpectedly");
                            self.disconnect(true, PeerDownReason::RemoteNoNotification);
                            return false;
                        }
                    }
                }

                // The held connection. If the peer restarted, the session
                // moves to it, so leave this loop for the new session.
                result = async { match pending_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => {
                    if self.on_pending_msg(result).await {
                        return false;
                    }
                }

                Some(msg) = self.peer_rx.recv() => {
                    match msg {
                        PeerOp::SendUpdate { session, update } => {
                            // The server resends its routes for this session.
                            if session != self.session {
                                debug!(peer_ip = %peer_ip, session, current = self.session,
                                       "dropping UPDATE built for an earlier session");
                                continue;
                            }
                            self.send_queue.push(QueuedMessage::Update(update));
                            if !self.send_queue_if_mrai_open() {
                                return false;
                            }
                        }
                        PeerOp::GetStatistics(response) => {
                            let _ = response.send(self.statistics.clone());
                        }
                        PeerOp::SendRouteRefresh { afi, safi, subtype } => {
                            // RFC 2918: Only send if capability was negotiated
                            if !self.capabilities.route_refresh {
                                warn!(peer_ip = %peer_ip,
                                      "cannot send ROUTE_REFRESH: capability not negotiated");
                                continue;
                            }

                            // Validate that the specific AFI/SAFI was negotiated
                            let afi_safi = AfiSafi::new(afi, safi);
                            if !self.capabilities.supports_afi_safi(&afi_safi) {
                                warn!(peer_ip = %peer_ip,
                                      afi = ?afi,
                                      safi = ?safi,
                                      "cannot send ROUTE_REFRESH: AFI/SAFI not negotiated");
                                continue;
                            }

                            // RFC 7313 Section 4: no BoRR before our End-of-RIB.
                            if matches!(subtype, RouteRefreshSubtype::BoRR | RouteRefreshSubtype::EoRR)
                                && !self.eor_sent.contains(&afi_safi)
                            {
                                warn!(peer_ip = %peer_ip, ?afi, ?safi, ?subtype,
                                      "suppressing BoRR/EoRR: EoR not yet sent (RFC 7313)");
                                continue;
                            }

                            let refresh_msg = RouteRefreshMessage {
                                afi,
                                safi,
                                subtype,
                            };
                            info!(peer_ip = %peer_ip, ?afi, ?safi, ?subtype, "queued ROUTE_REFRESH");
                            self.send_queue
                                .push(QueuedMessage::RouteRefresh(refresh_msg.serialize()));
                            if !self.send_queue_if_mrai_open() {
                                return false;
                            }
                        }
                        PeerOp::HardReset => {
                            info!(peer_ip = %peer_ip, "hard reset requested");

                            // Send CEASE/ADMINISTRATIVE_RESET notification
                            let notif = NotificationMessage::new(
                                BgpError::Cease(CeaseSubcode::AdministrativeReset),
                                Vec::new()
                            );

                            let _ = self.send_notification(notif.clone());

                            // Close connection and transition to Idle (FSM handles this)
                            self.try_process_event(&FsmEvent::NotifMsgVerErr(notif)).await;

                            // Do NOT return true - keep task alive for reconnection
                            return false;
                        }
                        PeerOp::Shutdown(subcode) => {
                            info!(peer_ip = %peer_ip, "shutdown requested");
                            let notif = NotificationMessage::new(BgpError::Cease(subcode), Vec::new());
                            let _ = self.send_notification(notif.clone());
                            // This path skips disconnect(), so report here.
                            self.metric(
                                metrics::SESSION_DOWN_COUNT,
                                1,
                                Unit::Count,
                                &[("Peer", &peer_ip)],
                                &[&["Peer"]],
                                &[("Reason", &PeerDownReason::LocalNotification(notif))],
                            );
                            return true;
                        }
                        PeerOp::AutomaticStop(subcode) => {
                            self.try_process_event(&FsmEvent::AutomaticStop(subcode)).await;
                            // After disconnect, so a GR restart timer is cancelled too
                            self.set_manually_stopped();
                            return false;
                        }
                        PeerOp::ManualStop => {
                            info!(peer_ip = %peer_ip, "ManualStop received");
                            self.try_process_event(&FsmEvent::ManualStop).await;
                            return false;
                        }
                        PeerOp::LocalRibSent { session, afi_safi } => {
                            if session != self.session {
                                continue;
                            }
                            debug!(peer_ip = %peer_ip, %afi_safi, "loc-rib sent");

                            self.queue_eor(afi_safi);
                            if !self.send_queue_if_mrai_open() {
                                return false;
                            }
                        }
                        PeerOp::ManualStart
                        | PeerOp::ManualStartPassive
                        | PeerOp::AutomaticStart
                        | PeerOp::AutomaticStartPassive => {
                            // Ignored when connected
                        }
                        PeerOp::TcpConnectionAccepted { tcp_tx, tcp_rx } => {
                            if self.on_conn_accepted(tcp_tx, tcp_rx).await {
                                return false;
                            }
                        }
                    }
                }

                // The server processed one of our route updates
                _ = route_update_permits.acquire(), if no_route_update_permit => {}

                _ = timer_interval.tick() => {
                    // Messages left unread while the server is behind count
                    // as received for the hold timer.
                    if no_route_update_permit && self.conn.as_ref().is_some_and(|c| !c.msg_rx.is_empty()) {
                        self.fsm.timers.reset_hold_timer();
                    }
                    // Hold timer check
                    if self.fsm.timers.hold_timer_expired() {
                        error!(peer_ip = %peer_ip, "hold timer expired");
                        self.try_process_event(&FsmEvent::HoldTimerExpires).await;
                        return false;
                    }

                    // Keepalive timer check
                    if self.fsm.timers.keepalive_timer_expired() {
                        if let Err(e) = self.process_event(&FsmEvent::KeepaliveTimerExpires).await {
                            error!(peer_ip = %peer_ip, error = %e, "failed to send keepalive");
                            self.disconnect(true, PeerDownReason::LocalNoNotification(FsmEvent::KeepaliveTimerExpires));
                            return false;
                        }
                    }
                }

                // Flush coalesced route updates to server
                _ = flush_interval.tick(), if has_pending_routes && !no_route_update_permit => {
                    self.flush_pending_routes();
                }

                // MRAI timer - send the queue
                _ = sleep_future, if next_send_time.is_some() => {
                    if !self.send_queue_if_mrai_open() {
                        return false;
                    }
                }
            }

            // Check if we transitioned out of Established
            match self.fsm.state() {
                BgpState::Established => {}
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::peer::states::tests::create_test_peer_with_state;
    use crate::bgp::peer::BgpOpenParams;
    use crate::bgp::peer::{PeerCapabilities, PeerConn, PendingRoute};
    use crate::bgp::server::ops::ServerOp;
    use crate::bgp::wire::msg_keepalive::KeepaliveMessage;
    use crate::bgp::wire::msg_notification::{
        CeaseSubcode, MessageHeaderError, OpenMessageError, UpdateMessageError,
    };
    use crate::bgp::wire::msg_update::UpdateMessage;
    use crate::bgp::wire::msg_update_types::Nlri;
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::bgp::wire::DEFAULT_FORMAT;
    use crate::net::{IpNetwork, Ipv4Net};
    use std::future;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio::sync::{mpsc, Semaphore};
    use tokio::time::{interval, timeout};

    #[tokio::test]
    async fn test_established_ignores_start_events() {
        // RFC 4271 8.2.2: Events 1, 3-7 (Start events) are ignored in Established state
        let start_events = vec![
            FsmEvent::ManualStart,
            FsmEvent::AutomaticStart,
            FsmEvent::ManualStartPassive,
            FsmEvent::AutomaticStartPassive,
        ];

        for event in start_events {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();
            let initial_counter = peer.fsm.connect_retry_counter;

            peer.process_event(&event).await.unwrap();

            assert_eq!(
                peer.state(),
                BgpState::Established,
                "Start event {:?} should be ignored in Established state",
                event
            );
            assert!(peer.conn.is_some(), "TCP connection should remain");
            assert_eq!(peer.fsm.connect_retry_counter, initial_counter);
            assert!(peer.fsm.timers.hold_timer_started.is_some());
            assert!(peer.fsm.timers.keepalive_timer_started.is_some());
        }
    }

    #[tokio::test]
    async fn test_established_manual_stop() {
        // RFC 4271 8.2.2: ManualStop -> send NOTIFICATION with Cease, -> Idle
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 5;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.config.send_notification_without_open = true;

        peer.process_event(&FsmEvent::ManualStop).await.unwrap();

        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert_eq!(
            peer.fsm.connect_retry_counter, 0,
            "ConnectRetryCounter should be set to zero"
        );
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
        assert_eq!(
            peer.statistics.notification_sent, 1,
            "NOTIFICATION with Cease should be sent"
        );
        assert!(peer.manually_stopped, "manually_stopped flag should be set");
    }

    #[tokio::test]
    async fn test_established_automatic_stop() {
        // RFC 4271 8.2.2: AutomaticStop -> send NOTIFICATION, -> Idle
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 2;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.config.send_notification_without_open = true;

        let result = peer
            .process_event(&FsmEvent::AutomaticStop(CeaseSubcode::MaxPrefixesReached))
            .await;

        assert!(result.is_err(), "AutomaticStop should return error");
        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 3,
            "ConnectRetryCounter should be incremented"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
        assert_eq!(
            peer.statistics.notification_sent, 1,
            "NOTIFICATION with Cease should be sent"
        );
    }

    #[tokio::test]
    async fn test_established_hold_timer_expires() {
        // RFC 4271 8.2.2: HoldTimer_Expires -> send NOTIFICATION, -> Idle
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 1;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.config.send_notification_without_open = true;

        peer.process_event(&FsmEvent::HoldTimerExpires)
            .await
            .unwrap();

        assert_eq!(peer.state(), BgpState::Idle);
        assert_eq!(
            peer.statistics.notification_sent, 1,
            "NOTIFICATION with HoldTimerExpired should be sent"
        );
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 2,
            "ConnectRetryCounter should be incremented"
        );
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
    }

    #[tokio::test]
    async fn test_established_keepalive_timer_expires() {
        // RFC 4271 8.2.2: KeepaliveTimer_Expires -> send KEEPALIVE, stay Established
        let test_cases = vec![
            (180, true), // (hold_time, should_restart_timer)
            (0, false),  // hold_time=0 should not restart timer
        ];

        for (hold_time, should_restart) in test_cases {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.fsm.timers.set_negotiated_hold_time(hold_time);
            if hold_time > 0 {
                peer.fsm.timers.start_hold_timer();
                peer.fsm.timers.start_keepalive_timer();
            }
            let initial_keepalive_sent = peer.statistics.keepalive_sent;

            peer.process_event(&FsmEvent::KeepaliveTimerExpires)
                .await
                .unwrap();

            assert_eq!(peer.state(), BgpState::Established);
            assert_eq!(
                peer.statistics.keepalive_sent,
                initial_keepalive_sent + 1,
                "KEEPALIVE message should be sent (hold_time={})",
                hold_time
            );
            assert!(peer.conn.is_some(), "TCP connection should remain");

            if should_restart {
                assert!(
                    peer.fsm.timers.keepalive_timer_started.is_some(),
                    "KeepaliveTimer should be restarted when hold_time > 0"
                );
            } else {
                assert!(
                    peer.fsm.timers.keepalive_timer_started.is_none(),
                    "KeepaliveTimer should NOT be restarted when hold_time is zero"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_established_keepalive_received() {
        // RFC 4271 8.2.2: KeepaliveMsg -> reset HoldTimer if non-zero, stay Established
        let test_cases = vec![
            (180, true), // (hold_time, should_reset_hold_timer)
            (0, false),  // hold_time=0 should not reset hold timer
        ];

        for (hold_time, should_reset) in test_cases {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.fsm.timers.set_negotiated_hold_time(hold_time);
            if hold_time > 0 {
                peer.fsm.timers.start_hold_timer();
                peer.fsm.timers.start_keepalive_timer();
            }
            peer.consecutive_down_count = 3;
            peer.config.damp_peer_oscillations = true;

            // Set established_at to simulate stable connection
            peer.established_at =
                Some(std::time::Instant::now() - std::time::Duration::from_secs(200));

            peer.process_event(&FsmEvent::BgpKeepaliveReceived)
                .await
                .unwrap();

            assert_eq!(peer.state(), BgpState::Established);
            assert!(peer.conn.is_some(), "TCP connection should remain");

            if should_reset {
                assert!(
                    peer.fsm.timers.hold_timer_started.is_some(),
                    "Hold timer should be reset when hold_time > 0"
                );
            } else {
                assert!(
                    peer.fsm.timers.hold_timer_started.is_none(),
                    "Hold timer should NOT be reset when hold_time is zero"
                );
            }

            if hold_time > 0 {
                assert_eq!(
                    peer.consecutive_down_count, 0,
                    "Damping counter should be reset after stable connection"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_established_update_received() {
        // RFC 4271 8.2.2: UpdateMsg -> reset HoldTimer if non-zero, stay Established
        let test_cases = vec![
            (180, true), // (hold_time, should_reset_hold_timer)
            (0, false),  // hold_time=0 should not reset hold timer
        ];

        for (hold_time, should_reset) in test_cases {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.fsm.timers.set_negotiated_hold_time(hold_time);
            if hold_time > 0 {
                peer.fsm.timers.start_hold_timer();
                peer.fsm.timers.start_keepalive_timer();
            }

            peer.process_event(&FsmEvent::BgpUpdateReceived)
                .await
                .unwrap();

            assert_eq!(peer.state(), BgpState::Established);
            assert!(peer.conn.is_some(), "TCP connection should remain");

            if should_reset {
                assert!(
                    peer.fsm.timers.hold_timer_started.is_some(),
                    "Hold timer should be reset when hold_time > 0"
                );
            } else {
                assert!(
                    peer.fsm.timers.hold_timer_started.is_none(),
                    "Hold timer should NOT be reset when hold_time is zero"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_established_update_msg_error() {
        // RFC 4271 8.2.2: UpdateMsgErr -> send NOTIFICATION, -> Idle
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 3;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.config.send_notification_without_open = true;

        let notif = NotificationMessage::new(
            BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
            vec![],
        );

        let result = peer.process_event(&FsmEvent::BgpUpdateMsgErr(notif)).await;

        assert!(result.is_err(), "UpdateMsgErr should return error");
        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 4,
            "ConnectRetryCounter should be incremented"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
        assert_eq!(
            peer.statistics.notification_sent, 1,
            "NOTIFICATION should be sent"
        );
    }

    #[tokio::test]
    async fn test_established_tcp_connection_fails() {
        // RFC 4271 8.2.2: TcpConnectionFails -> Idle (no NOTIFICATION)
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 2;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();

        // Simulate TCP connection failure by dropping the connection
        peer.conn = None;

        peer.process_event(&FsmEvent::TcpConnectionFails)
            .await
            .unwrap();

        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 3,
            "ConnectRetryCounter should be incremented"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
        assert_eq!(
            peer.statistics.notification_sent, 0,
            "No NOTIFICATION should be sent on TCP failure"
        );
    }

    #[tokio::test]
    async fn test_established_notification_received() {
        use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};

        // RFC 4271 8.2.2: NotifMsg -> Idle
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 1;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();

        let notif = NotificationMessage::new(
            BgpError::Cease(CeaseSubcode::AdministrativeShutdown),
            vec![],
        );
        peer.process_event(&FsmEvent::NotifMsg(notif))
            .await
            .unwrap();

        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 2,
            "ConnectRetryCounter should be incremented"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
    }

    #[tokio::test]
    async fn test_established_fsm_error_connect_retry_timer() {
        // RFC 4271 6.6: Event 9 (ConnectRetryTimerExpires) in Established -> FSM Error
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.connect_retry_counter = 1;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.config.send_notification_without_open = true;

        let result = peer
            .process_event(&FsmEvent::ConnectRetryTimerExpires)
            .await;

        assert!(result.is_err(), "FSM error should return error");
        assert_eq!(peer.state(), BgpState::Idle);
        assert!(peer.conn.is_none(), "TCP connection should be dropped");
        assert!(
            peer.fsm.timers.connect_retry_started.is_none(),
            "ConnectRetryTimer should be set to zero"
        );
        assert_eq!(
            peer.fsm.connect_retry_counter, 2,
            "ConnectRetryCounter should be incremented"
        );
        assert!(
            peer.fsm.timers.hold_timer_started.is_none(),
            "Hold timer should be stopped"
        );
        assert!(
            peer.fsm.timers.keepalive_timer_started.is_none(),
            "Keepalive timer should be stopped"
        );
        assert_eq!(
            peer.statistics.notification_sent, 1,
            "NOTIFICATION should be sent"
        );
    }

    #[tokio::test]
    async fn test_established_damping_reset_after_stability() {
        // Test that consecutive_down_count is reset after stable connection
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.consecutive_down_count = 5;
        peer.config.damp_peer_oscillations = true;

        // Set established_at to simulate stable connection (longer than hold_time)
        let hold_time = peer.fsm.timers.hold_time;
        peer.established_at =
            Some(std::time::Instant::now() - hold_time - std::time::Duration::from_secs(1));

        peer.process_event(&FsmEvent::BgpKeepaliveReceived)
            .await
            .unwrap();

        assert_eq!(
            peer.consecutive_down_count, 0,
            "Damping counter should be reset after stable connection"
        );
    }

    #[tokio::test]
    async fn test_established_damping_not_reset_before_stability() {
        // Test that consecutive_down_count is NOT reset before stability threshold
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        peer.consecutive_down_count = 3;
        peer.config.damp_peer_oscillations = true;

        // Set established_at to simulate recent connection (less than hold_time)
        peer.established_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(10));

        peer.process_event(&FsmEvent::BgpKeepaliveReceived)
            .await
            .unwrap();

        assert_eq!(
            peer.consecutive_down_count, 3,
            "Damping counter should NOT be reset before stability threshold"
        );
    }

    #[tokio::test]
    async fn test_established_fsm_errors() {
        // RFC 4271: Events 12-13, 20-22 in Established -> FSM Error
        let events = vec![
            FsmEvent::DelayOpenTimerExpires,
            FsmEvent::IdleHoldTimerExpires,
            FsmEvent::BgpOpenWithDelayOpenTimer(BgpOpenParams {
                peer_asn: 65001,
                peer_hold_time: 180,
                peer_bgp_id: 0x02020202,
                local_asn: 65000,
                local_hold_time: 180,
                peer_capabilities: PeerCapabilities::default(),
            }),
            FsmEvent::BgpHeaderErr(NotificationMessage::new(
                BgpError::MessageHeaderError(MessageHeaderError::BadMessageLength),
                vec![],
            )),
            FsmEvent::BgpOpenMsgErr(NotificationMessage::new(
                BgpError::OpenMessageError(OpenMessageError::UnsupportedVersionNumber),
                vec![],
            )),
        ];

        for event in events {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.fsm.connect_retry_counter = 3;
            peer.fsm.timers.start_hold_timer();
            peer.fsm.timers.start_keepalive_timer();
            peer.config.send_notification_without_open = true;

            let result = peer.process_event(&event).await;

            assert!(result.is_err(), "FSM error should return error");
            assert_eq!(peer.state(), BgpState::Idle);
            assert!(peer.conn.is_none(), "TCP connection should be dropped");
            assert!(
                peer.fsm.timers.connect_retry_started.is_none(),
                "ConnectRetryTimer should be set to zero"
            );
            assert_eq!(
                peer.fsm.connect_retry_counter, 4,
                "ConnectRetryCounter should be incremented"
            );
            assert!(
                peer.fsm.timers.hold_timer_started.is_none(),
                "Hold timer should be stopped"
            );
            assert!(
                peer.fsm.timers.keepalive_timer_started.is_none(),
                "Keepalive timer should be stopped"
            );
            assert_eq!(
                peer.statistics.notification_sent, 1,
                "NOTIFICATION should be sent"
            );
        }
    }

    #[tokio::test]
    async fn test_established_mrai_send() {
        // RFC 4271 Section 9.2.1.1: an UPDATE goes out at once when MRAI allows,
        // even if more are already waiting in the channel.
        let mrai = Duration::from_secs(30);
        // (name, mrai, last_update_sent, UPDATE sessions, expected sent, expected queued)
        let tests = [
            ("MRAI 0 sends all", Duration::ZERO, None, vec![2, 2], 2, 0),
            ("MRAI window open sends first", mrai, None, vec![2, 2], 1, 1),
            (
                "MRAI window closed queues all",
                mrai,
                Some(Instant::now()),
                vec![2, 2],
                0,
                2,
            ),
            (
                "UPDATEs for an earlier session dropped",
                Duration::ZERO,
                None,
                vec![1, 2, 1],
                1,
                0,
            ),
        ];

        for (name, mrai_interval, last_update_sent, sessions, sent, queued) in tests {
            let mut peer = create_test_peer_with_state(BgpState::Established).await;
            peer.session = 2;
            peer.mrai_interval = mrai_interval;
            peer.last_update_sent = last_update_sent;
            let (peer_tx, peer_rx) = mpsc::unbounded_channel();
            peer.peer_rx = peer_rx;
            for session in sessions {
                peer_tx
                    .send(PeerOp::SendUpdate {
                        session,
                        update: vec![0; 19],
                    })
                    .unwrap();
            }

            let _ = timeout(Duration::from_millis(500), peer.handle_established()).await;

            assert_eq!(peer.statistics.update_sent, sent, "{name}: sent");
            assert_eq!(peer.send_queue.len(), queued, "{name}: queued");
        }
    }

    #[tokio::test]
    async fn test_established_stops_reading_while_server_behind() {
        const ROUTES: usize = 50;

        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        // One route update of at most 10 routes at the server
        peer.route_flush_watermark = 10;
        peer.route_update_permits = Arc::new(Semaphore::new(1));
        let (server_tx, mut server_rx) = mpsc::unbounded_channel();
        peer.server_tx = server_tx;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut remote, _) = listener.accept().await.unwrap();
        let (tcp_rx, tcp_tx) = client.into_split();
        peer.conn = Some(PeerConn::new(tcp_tx, tcp_rx));

        // One UPDATE per route
        let updates: Vec<UpdateMessage> = (0..ROUTES as u32)
            .flat_map(|i| {
                let nlri = Nlri {
                    prefix: IpNetwork::V4(Ipv4Net {
                        addr: Ipv4Addr::from(0x0a00_0000 + (i << 8)),
                        prefix_length: 24,
                    }),
                    path_id: None,
                };
                UpdateMessage::new_withdraws(vec![nlri], DEFAULT_FORMAT)
            })
            .collect();
        let _writer = tokio::spawn(async move {
            for update in updates {
                remote.write_all(&update.serialize()).await.unwrap();
            }
            // Keep the connection open.
            future::pending::<()>().await;
        });
        let _peer_task = tokio::spawn(async move { peer.handle_established().await });

        // The server is busy: hold every batch unprocessed.
        let mut held = Vec::new();
        let mut routes = 0;
        while let Ok(Some(op)) = timeout(Duration::from_secs(1), server_rx.recv()).await {
            if let ServerOp::PeerUpdate { routes: batch, .. } = &op {
                assert!(batch.iter().all(|r| matches!(r, PendingRoute::Withdraw(_))));
                routes += batch.len();
                held.push(op);
            }
        }
        assert_eq!(held.len(), 1);
        assert!(routes < ROUTES, "peer read all {routes} routes");

        // The server catches up: the rest arrives.
        drop(held);
        while routes < ROUTES {
            let op = timeout(Duration::from_secs(5), server_rx.recv())
                .await
                .expect("peer did not read again after the server caught up")
                .unwrap();
            if let ServerOp::PeerUpdate { routes: batch, .. } = op {
                routes += batch.len();
            }
        }
        assert_eq!(routes, ROUTES);
    }

    /// An Established peer, hold time 3s, with 256 KB of UPDATEs queued for a
    /// remote end that doesn't read. Both socket buffers are 4 KB, so the
    /// UPDATEs don't fit. Returns the peer, its op sender, the remote end and
    /// the bytes queued.
    async fn peer_with_full_socket() -> (Peer, mpsc::UnboundedSender<PeerOp>, TcpStream, Vec<u8>) {
        let listen_socket = TcpSocket::new_v4().unwrap();
        listen_socket.set_recv_buffer_size(4096).unwrap();
        listen_socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listen_socket.listen(1).unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        let client = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (remote, _) = listener.accept().await.unwrap();

        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        let (tcp_rx, tcp_tx) = client.into_split();
        peer.conn = Some(PeerConn::new(tcp_tx, tcp_rx));
        peer.fsm.timers.set_negotiated_hold_time(3);
        // No KEEPALIVEs from us, so the remote end reads only UPDATEs.
        peer.fsm.timers.keepalive_time = Duration::from_secs(3600);
        peer.fsm.timers.start_hold_timer();
        peer.fsm.timers.start_keepalive_timer();
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();
        peer.peer_rx = peer_rx;

        let mut queued = Vec::new();
        for idx in 0..64u8 {
            let update = vec![idx; 4096];
            queued.extend(&update);
            peer_tx
                .send(PeerOp::SendUpdate {
                    session: peer.session,
                    update,
                })
                .unwrap();
        }
        (peer, peer_tx, remote, queued)
    }

    #[tokio::test]
    async fn test_established_hold_timer_expires_while_peer_not_reading() {
        let (mut peer, _peer_tx, _remote, _) = peer_with_full_socket().await;

        timeout(Duration::from_secs(10), peer.handle_established())
            .await
            .expect("hold timer did not expire");

        assert_eq!(peer.state(), BgpState::Idle);
    }

    #[tokio::test]
    async fn test_established_peer_not_reading_stays_up_on_keepalives() {
        let (mut peer, _peer_tx, remote, queued) = peer_with_full_socket().await;
        let (mut remote_rx, mut remote_tx) = remote.into_split();
        let _keepalives = tokio::spawn(async move {
            let mut ticks = interval(Duration::from_secs(1));
            loop {
                ticks.tick().await;
                remote_tx
                    .write_all(&KeepaliveMessage {}.serialize())
                    .await
                    .unwrap();
            }
        });

        // Twice the hold time, with the socket full.
        let result = timeout(Duration::from_secs(6), peer.handle_established()).await;
        assert!(
            result.is_err(),
            "session ended although the peer sent KEEPALIVEs"
        );
        assert_eq!(peer.state(), BgpState::Established);

        // Once the remote end reads, it gets every UPDATE in order.
        let mut received = vec![0; queued.len()];
        timeout(Duration::from_secs(5), remote_rx.read_exact(&mut received))
            .await
            .expect("UPDATEs not delivered")
            .unwrap();
        assert_eq!(received, queued);
    }

    #[tokio::test]
    async fn test_notification_skips_queued_updates() {
        let (mut peer, _peer_tx, remote, queued) = peer_with_full_socket().await;
        // Moves the UPDATEs into the connection's queue.
        let _ = timeout(Duration::from_millis(100), peer.handle_established()).await;

        let notif =
            NotificationMessage::new(BgpError::Cease(CeaseSubcode::AdministrativeReset), vec![]);
        peer.config.send_notification_without_open = true;
        peer.send_notification(notif.clone()).unwrap();
        peer.conn = None;

        // The peer reads only after the connection is dropped: whole UPDATEs,
        // then the NOTIFICATION.
        let mut received = Vec::new();
        timeout(
            Duration::from_secs(5),
            remote.into_split().0.read_to_end(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        let (updates, rest) = received.split_at(received.len() - notif.serialize().len());
        assert_eq!(rest, notif.serialize());
        assert_eq!(updates.len() % 4096, 0);
        assert!(updates.len() < queued.len(), "queued UPDATEs were sent");
        assert_eq!(updates, &queued[..updates.len()]);
    }

    #[tokio::test]
    async fn test_established_ignores_local_rib_sent_for_earlier_session() {
        // No End-of-RIB before the server resends its routes for this session.
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let mut peer = create_test_peer_with_state(BgpState::Established).await;
        peer.session = 2;
        let (peer_tx, peer_rx) = mpsc::unbounded_channel();
        peer.peer_rx = peer_rx;
        peer_tx
            .send(PeerOp::LocalRibSent {
                session: 1,
                afi_safi,
            })
            .unwrap();

        let _ = timeout(Duration::from_millis(200), peer.handle_established()).await;

        assert!(peer.eor_sent.is_empty());
        assert_eq!(peer.statistics.update_sent, 0);
    }
}
