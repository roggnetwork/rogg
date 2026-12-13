// Copyright 2026 bgpgg Authors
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

mod cmd_bgp;
mod cmd_configure;
mod cmd_rpki;
mod cmd_show;
mod grammar;
mod parser;
mod shell;
mod util;

use std::collections::HashMap;
use std::process;

use rogg::conf::fs::{default_socket_path, system_socket_path};
use shell::{Service, Shell};

#[tokio::main]
async fn main() {
    let (grpc_addrs, command) = parse_args();
    let shell = Shell::new(grpc_addrs, command);

    if let Err(err) = shell.run().await {
        eprintln!("{}", err);
        process::exit(1);
    }
}

fn parse_args() -> (HashMap<Service, String>, Option<Vec<String>>) {
    let mut args = std::env::args().skip(1);
    let mut bgp_addr: Option<String> = None;
    let mut command = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bgp-addr" => {
                bgp_addr = Some(args.next().unwrap_or_else(|| {
                    eprintln!("{arg} requires a value");
                    process::exit(1);
                }));
            }
            _ => {
                command.push(arg);
                command.extend(args);
                break;
            }
        }
    }

    let bgp_addr = bgp_addr.unwrap_or_else(|| {
        // The user's own daemon first, then the system one.
        let mut sockets = vec![default_socket_path("rogg-bgpd")];
        let system = system_socket_path("rogg-bgpd");
        if !sockets.contains(&system) {
            sockets.push(system);
        }
        match sockets.iter().find(|socket| socket.exists()) {
            Some(socket) => format!("unix:{}", socket.display()),
            None => {
                let tried: Vec<String> = sockets
                    .iter()
                    .map(|socket| socket.display().to_string())
                    .collect();
                eprintln!(
                    "no rogg-bgpd socket at {}; is it running? Or pass --bgp-addr <addr>",
                    tried.join(" or ")
                );
                process::exit(1);
            }
        }
    });

    let mut grpc_addrs = HashMap::new();
    grpc_addrs.insert(Service::Bgpgg, bgp_addr);

    let command = if command.is_empty() {
        None
    } else {
        Some(command)
    };

    (grpc_addrs, command)
}
