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

//! Subprocess harness for end-to-end ggsh tests. Spawns a real `rogg-bgpd`
//! and shells out to a real `ggsh`, both pointed at an isolated tempdir.
//! State is verified via `rogg::bgp::grpc::BgpClient` and by re-parsing
//! `rogg.conf` from disk.

#![allow(dead_code)]

use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rogg::bgp::grpc::BgpClient;
use rogg::conf::bgp::BgpConfig;
use rogg::conf::testutil::TempDir;

/// Subprocess-based ggsh harness. Each `Rogg` owns one `rogg-bgpd` child
/// plus a tempdir scoped to it: rogg.conf, gRPC socket, history --
/// all live under the tempdir so parallel tests cannot trample each other.
pub struct Rogg {
    daemon: Child,
    _tempdir: TempDir,
    config_path: PathBuf,
    grpc_socket: PathBuf,
    state_dir: PathBuf,
    pub client: BgpClient,
}

impl Rogg {
    /// Spawn `rogg-bgpd` against a freshly seeded `rogg.conf`, serving
    /// gRPC on a socket in the tempdir.
    pub async fn new(seed_conf: &str) -> Self {
        let tempdir = TempDir::new().expect("create harness tempdir");
        let config_path = tempdir.path().join("rogg.conf");
        std::fs::write(&config_path, seed_conf).expect("write seed rogg.conf");

        let grpc_socket = tempdir.path().join("rogg-bgpd.sock");
        let state_dir = tempdir.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("create harness scratch dir");

        let bgpd_bin = bgpd_bin_path();
        let mut daemon = Command::new(&bgpd_bin)
            .arg("--config")
            .arg(&config_path)
            .arg("--grpc-socket")
            .arg(&grpc_socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {}", bgpd_bin.display(), e));

        let url = format!("unix:{}", grpc_socket.display());
        let client = match wait_for_grpc(&url, &mut daemon, Duration::from_secs(10)).await {
            Ok(c) => c,
            Err(e) => {
                let _ = daemon.kill();
                panic!("gRPC at {} never accepted: {}", url, e);
            }
        };

        Rogg {
            daemon,
            _tempdir: tempdir,
            config_path,
            grpc_socket,
            state_dir,
            client,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn grpc_socket(&self) -> &Path {
        &self.grpc_socket
    }

    /// Pre-built `Command` pointed at the daemon's socket.
    /// `XDG_STATE_HOME` is scoped to the tempdir so each test gets its own
    /// ggsh history file.
    pub fn ggsh_command(&self) -> Command {
        let mut cmd = Command::new(ggsh_bin_path());
        cmd.arg("--bgp-addr")
            .arg(format!("unix:{}", self.grpc_socket.display()))
            .env("XDG_STATE_HOME", &self.state_dir);
        cmd
    }

    /// Run `ggsh` with `stdin` text, close stdin, wait for exit. Asserts
    /// the process exited 0 and returns combined stdout+stderr -- per-line
    /// errors from the shell go to stderr but the process itself stays
    /// on the success exit code in piped mode.
    pub fn ggsh(&self, stdin: &str) -> String {
        let mut child = self
            .ggsh_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ggsh");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin.as_bytes())
            .expect("write ggsh stdin");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait ggsh");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.status.success(),
            "ggsh exited {}: {}",
            out.status,
            combined
        );
        combined
    }

    /// Run `ggsh` with one-shot subcommand args (e.g. `ggsh show bgp summary`).
    /// Asserts success; returns combined stdout+stderr.
    pub fn ggsh_cmd(&self, args: &[&str]) -> String {
        let out = self
            .ggsh_command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run ggsh subcommand");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.status.success(),
            "ggsh {:?} exited {}: {}",
            args,
            out.status,
            combined
        );
        combined
    }

    /// Spawn `ggsh` under a PTY for real interactive-mode testing.
    pub fn ggsh_pty(&self) -> (File, Child) {
        // `pty_fd` is what the test reads/writes; `tty_fd` is what the
        // child sees as its controlling terminal.
        let mut pty_fd: i32 = -1;
        let mut tty_fd: i32 = -1;
        // SAFETY: openpty writes the two fds out-params; nullable args
        // are passed as null per libc docs.
        let rc = unsafe {
            libc::openpty(
                &mut pty_fd,
                &mut tty_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());

        let pty = unsafe { File::from_raw_fd(pty_fd) };
        let tty = unsafe { OwnedFd::from_raw_fd(tty_fd) };
        let stdin = tty.try_clone().expect("dup tty for stdin");
        let stdout = tty.try_clone().expect("dup tty for stdout");
        let stderr = tty;

        let mut cmd = self.ggsh_command();
        cmd.stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        // SAFETY: setsid/TIOCSCTTY are async-signal-safe and required
        // to make the slave the controlling terminal of the child.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn().expect("spawn ggsh under pty");
        (pty, child)
    }

    /// Run a single command at the real interactive prompt and return the
    /// captured PTY output (rustyline echo + prompt + command output).
    pub fn ggsh_pty_run(&self, cmd: &str) -> String {
        let (mut pty, mut child) = self.ggsh_pty();
        let mut reader = pty.try_clone().expect("dup pty");
        let drain = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            buf
        });

        pty.write_all(cmd.as_bytes()).expect("write pty");
        pty.write_all(b"\n").expect("write newline");
        std::thread::sleep(Duration::from_millis(300));
        // Ctrl-D: rustyline returns Eof, run_interactive breaks the loop.
        pty.write_all(&[0x04]).expect("write EOF");
        drop(pty);

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();

        String::from_utf8_lossy(&drain.join().expect("drain thread")).into_owned()
    }

    /// Spawn `ggsh` with `stdin_prefix` written but not closed. Caller
    /// drives the child's stdin to keep configure mode open across
    /// concurrency tests.
    pub fn ggsh_spawn(&self, stdin_prefix: &str) -> Child {
        let mut child = self
            .ggsh_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ggsh");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_prefix.as_bytes())
            .expect("write ggsh stdin prefix");
        child
    }

    /// Stop the daemon with SIGTERM and wait for it to exit.
    pub fn stop(&mut self) -> ExitStatus {
        // SAFETY: kill(2) on our own child's pid.
        let rc = unsafe { libc::kill(self.daemon.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
        self.daemon.wait().expect("wait daemon")
    }

    /// Daemon's view via `GetConfig`, parsed back into `BgpConfig`.
    pub async fn running_config(&self) -> BgpConfig {
        let config = self.client.get_config().await.expect("get_config");
        BgpConfig::from_conf_str(&config.text).expect("parse running config")
    }

    /// On-disk `rogg.conf`, parsed.
    pub fn read_rogg_conf(&self) -> BgpConfig {
        BgpConfig::from_conf_file(&self.config_path).expect("parse rogg.conf")
    }
}

impl Drop for Rogg {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

fn bgpd_bin_path() -> PathBuf {
    bin_path("ROGG_BGPD_BIN", "rogg-bgpd")
}

fn ggsh_bin_path() -> PathBuf {
    bin_path("GGSH_BIN", "ggsh")
}

/// Resolve a binary location: explicit env var first, then
/// `<target-dir>/debug/<name>`, where target-dir is the one this test was
/// built into, so a custom CARGO_TARGET_DIR works. Falls through to
/// `release` when debug isn't built so `cargo test --release` still works.
fn bin_path(env_var: &str, name: &str) -> PathBuf {
    if let Some(p) = env::var_os(env_var) {
        return PathBuf::from(p);
    }
    // Cargo sets CARGO_TARGET_TMPDIR to <target-dir>/tmp for integration tests.
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("target dir");
    for profile in ["debug", "release"] {
        let candidate = target_dir.join(profile).join(name);
        if candidate.exists() {
            return candidate;
        }
    }
    panic!(
        "no {} binary; build it or set {}=path/to/{}",
        name, env_var, name
    );
}

/// Wait until the daemon answers gRPC at `url`. Aborts early if the
/// process exited, so failures point at the daemon rather than a timeout.
async fn wait_for_grpc(
    url: &str,
    daemon: &mut Child,
    timeout: Duration,
) -> Result<BgpClient, String> {
    let deadline = Instant::now() + timeout;
    let mut last_err = "no attempt".to_string();
    while Instant::now() < deadline {
        if let Some(status) = daemon.try_wait().ok().flatten() {
            return Err(format!("daemon exited early: {}", status));
        }
        match BgpClient::connect(url.to_string()).await {
            Ok(client) => match client.get_server_info().await {
                Ok(_) => return Ok(client),
                Err(e) => last_err = e.to_string(),
            },
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(last_err)
}

/// Helper: poll an async predicate until it returns Ok or `timeout` lapses.
pub async fn poll_until_ok<F, Fut, T, E>(timeout: Duration, mut f: F) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let deadline = Instant::now() + timeout;
    let mut last: Option<E> = None;
    while Instant::now() < deadline {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(last.expect("polled at least once"))
}
