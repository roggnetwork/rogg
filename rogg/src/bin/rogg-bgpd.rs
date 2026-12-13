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

use clap::Parser;
use rogg::bgp::grpc::proto::bgp_service_server::BgpServiceServer;
use rogg::bgp::grpc::BgpGrpcService;
use rogg::bgp::server::BgpServer;
use rogg::conf::fs as conf_fs;
use std::fs;
use std::path::PathBuf;
use std::process;
use tokio::net::UnixListener;
use tokio::runtime::Builder;
use tokio::signal::unix::{signal, SignalKind};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing::{error, info};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

#[derive(Parser)]
#[command(name = "rogg-bgpd")]
#[command(about = "BGP daemon server", version)]
struct Args {
    /// Path to rogg.conf. Defaults to `/etc/rogg/rogg.conf`.
    #[arg(short, long, default_value_os_t = conf_fs::default_config_path())]
    config: PathBuf,

    /// gRPC socket. Defaults to `/run/rogg/rogg-bgpd.sock` as root, else
    /// `$XDG_RUNTIME_DIR/rogg/rogg-bgpd.sock` or `/tmp/rogg-<uid>/rogg-bgpd.sock`.
    #[arg(long, default_value_os_t = conf_fs::default_socket_path("rogg-bgpd"))]
    grpc_socket: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let server = BgpServer::new(args.config.clone()).unwrap_or_else(|err| {
        eprintln!(
            "Error: failed to start BGP server from {}: {}",
            args.config.display(),
            err
        );
        process::exit(1);
    });

    let level = match server.config.log_level.to_lowercase().as_str() {
        "error" => LevelFilter::ERROR,
        "warn" => LevelFilter::WARN,
        "info" => LevelFilter::INFO,
        "debug" => LevelFilter::DEBUG,
        "trace" => LevelFilter::TRACE,
        _ => LevelFilter::INFO,
    };

    tracing_subscriber::fmt()
        .with_max_level(level)
        .json()
        .with_current_span(false)
        .with_span_events(FmtSpan::NONE)
        .init();

    let runtime = Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(run(args, server))
}

async fn run(args: Args, server: BgpServer) -> Result<(), Box<dyn std::error::Error>> {
    let socket = conf_fs::bind_socket(&args.grpc_socket).map_err(|e| {
        format!(
            "gRPC socket {}: {}; pick another path with --grpc-socket <path>",
            args.grpc_socket.display(),
            e
        )
    })?;
    socket.set_nonblocking(true)?;
    let socket = UnixListener::from_std(socket)?;

    info!(
        bgp_addr = %server.config.listen_addr,
        grpc_socket = %args.grpc_socket.display(),
        asn = server.config.asn,
        router_id = %server.config.router_id,
        "BGP daemon starting"
    );

    let bgp = server.start().await?;
    let grpc_service = BgpGrpcService::new(bgp.clone());

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    tokio::select! {
        result = Server::builder()
            .add_service(BgpServiceServer::new(grpc_service))
            .serve_with_incoming(UnixListenerStream::new(socket)) => {
            if let Err(e) = result {
                error!(error = %e, "gRPC server error");
            }
        },

        _ = sigterm.recv() => {
            info!("received SIGTERM; shutting down");
        },

        _ = sigint.recv() => {
            info!("received SIGINT; shutting down");
        },
    }

    if let Err(e) = bgp.shutdown().await {
        error!(error = %e, "BGP server shutdown failed");
    }
    if let Err(e) = fs::remove_file(&args.grpc_socket) {
        error!(error = %e, grpc_socket = %args.grpc_socket.display(), "failed to remove gRPC socket");
    }
    Ok(())
}
