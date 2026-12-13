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

//! Filesystem primitives shared across rogg daemons: writing a daemon's
//! `service` block into `rogg.conf`, and the gRPC socket.
//!
//! All daemons share one `rogg.conf`. Each daemon writes only its own
//! `service <kind> { ... }` block and leaves the rest of the file byte for
//! byte, including blocks of daemons it can't parse.

use crate::conf::language::blocks;
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// How long a write waits for another daemon to release `rogg.conf.lock`.
pub const WRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a write retries a held `rogg.conf.lock`.
const WRITE_LOCK_RETRY: Duration = Duration::from_millis(10);

/// Replace the `service <kind>` block of the file at `path` with `block`,
/// or append it if the file has none. Keeps the previous file as
/// `<path>.prev`. Each file is written to a temp file, synced and renamed.
/// Holds an exclusive lock on `<path>.lock` throughout, waiting up to
/// `timeout` for it.
pub fn write_service_block(
    path: &Path,
    kind: &str,
    block: &str,
    timeout: Duration,
) -> io::Result<()> {
    let _lock = lock_for_write(path, timeout)?;
    let existing = match fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let new_text = match &existing {
        Some(text) => splice_service_block(text, kind, block)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        None => block.to_string(),
    };
    if let Some(text) = &existing {
        write_atomic(&prev_path_for(path), text)?;
    }
    write_atomic(path, &new_text)
}

/// The text of the `service <kind>` block in the file at `path`. `None`
/// if the file or the block doesn't exist.
pub fn read_service_block(path: &Path, kind: &str) -> io::Result<Option<String>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let range = find_service_block(&text, kind)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(range.map(|range| text[range].to_string()))
}

/// 64-bit FNV-1a hash of a config text.
pub fn config_hash(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:016x}", hash)
}

/// `text` with its `service <kind>` block replaced by `block`, or with
/// `block` appended after a blank line.
fn splice_service_block(text: &str, kind: &str, block: &str) -> Result<String, String> {
    match find_service_block(text, kind)? {
        Some(range) => Ok(format!(
            "{}{}{}",
            &text[..range.start],
            block,
            &text[range.end..]
        )),
        None if text.trim().is_empty() => Ok(block.to_string()),
        None => {
            let sep = if text.ends_with('\n') { "\n" } else { "\n\n" };
            Ok(format!("{}{}{}", text, sep, block))
        }
    }
}

/// Byte range of the top-level `service <kind> { ... }` block, with the
/// newline after its closing brace.
fn find_service_block(text: &str, kind: &str) -> Result<Option<Range<usize>>, String> {
    let blocks = blocks(text).map_err(|e| e.to_string())?;
    let Some(block) = blocks.into_iter().find(|b| b.header == ["service", kind]) else {
        return Ok(None);
    };
    let mut end = block.span.end;
    if text[end..].starts_with('\n') {
        end += 1;
    }
    Ok(Some(block.span.start..end))
}

/// Write `text` to a temp sibling, sync it and rename it over `path`.
fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

/// Take an exclusive lock on `<path>.lock`, waiting up to `timeout`. Held
/// until the returned file is dropped.
fn lock_for_write(path: &Path, timeout: Duration) -> io::Result<File> {
    let lock_path = lock_path_for(path);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{} is held by another writer", lock_path.display()),
                ));
            }
            Err(TryLockError::WouldBlock) => thread::sleep(WRITE_LOCK_RETRY),
        }
    }
}

/// The write lock of `path`: `<path>.lock`.
fn lock_path_for(path: &Path) -> PathBuf {
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    PathBuf::from(lock)
}

/// The previous version of `path`: `<path>.prev`.
pub fn prev_path_for(path: &Path) -> PathBuf {
    let mut prev = path.as_os_str().to_owned();
    prev.push(".prev");
    PathBuf::from(prev)
}

/// Default path for `rogg.conf`: `/etc/rogg/rogg.conf`. System daemon
/// config lives under `/etc/`, matching FRR (`/etc/frr/`) and BIRD
/// (`/etc/bird/`). Callers can override with `--config <path>`.
pub fn default_config_path() -> PathBuf {
    PathBuf::from("/etc/rogg/rogg.conf")
}

/// XDG-compliant per-user state directory for ggsh client data
/// (currently just `ggsh_history`). `${XDG_STATE_HOME:-$HOME/.local/state}/rogg`.
/// Per-operator client tooling stays on XDG; daemon paths do not.
pub fn user_state_dir() -> PathBuf {
    xdg_dir("XDG_STATE_HOME", ".local/state").join("rogg")
}

/// gRPC socket of `daemon` when it runs as root: `/run/rogg/<daemon>.sock`.
pub fn system_socket_path(daemon: &str) -> PathBuf {
    PathBuf::from(format!("/run/rogg/{}.sock", daemon))
}

/// Default gRPC socket of `daemon` for the current user.
pub fn default_socket_path(daemon: &str) -> PathBuf {
    // SAFETY: geteuid has no preconditions and can't fail.
    let uid = unsafe { libc::geteuid() };
    let runtime_dir = env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty());
    socket_dir(uid, runtime_dir.as_deref().map(Path::new)).join(format!("{}.sock", daemon))
}

/// Socket directory of user `uid`: `/run/rogg` for root, else
/// `$XDG_RUNTIME_DIR/rogg`, or `/tmp/rogg-<uid>` without one.
fn socket_dir(uid: u32, runtime_dir: Option<&Path>) -> PathBuf {
    match (uid, runtime_dir) {
        (0, _) => PathBuf::from("/run/rogg"),
        (_, Some(dir)) => dir.join("rogg"),
        (_, None) => PathBuf::from(format!("/tmp/rogg-{}", uid)),
    }
}

/// Bind the gRPC socket at `path`, creating its directory. Fails if the
/// directory belongs to another user, or a daemon is still listening
/// there. Replaces a stale socket left by a daemon that died. Owner and
/// group can connect.
pub fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
        // SAFETY: geteuid has no preconditions and can't fail.
        let uid = unsafe { libc::geteuid() };
        let owner = fs::metadata(dir)?.uid();
        if owner != uid && owner != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} belongs to another user", dir.display()),
            ));
        }
    }
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{} is in use by a running daemon", path.display()),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    Ok(listener)
}

fn xdg_dir(var: &str, fallback: &str) -> PathBuf {
    if let Some(v) = env::var_os(var) {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    home.join(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::testutil::TempDir;

    #[test]
    fn default_paths() {
        assert_eq!(default_config_path(), PathBuf::from("/etc/rogg/rogg.conf"));
        assert_eq!(
            system_socket_path("rogg-bgpd"),
            PathBuf::from("/run/rogg/rogg-bgpd.sock")
        );
        let runtime = Path::new("/run/user/1000");
        let cases = [
            (0, Some(runtime), "/run/rogg"),
            (1000, Some(runtime), "/run/user/1000/rogg"),
            (1000, None, "/tmp/rogg-1000"),
        ];
        for (uid, runtime_dir, expected) in cases {
            assert_eq!(socket_dir(uid, runtime_dir), PathBuf::from(expected));
        }
    }

    #[test]
    fn test_bind_socket() {
        let dir = TestDir::new();
        let path = dir.0.path().join("run").join("rogg-bgpd.sock");

        // Creates the directory; owner and group can connect.
        let listener = bind_socket(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);

        // A daemon is listening: refuse to take the socket.
        let err = bind_socket(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        // Not a socket: leave it alone.
        let file = dir.0.path().join("file");
        fs::write(&file, "x").unwrap();
        let err = bind_socket(&file).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(dir.read("file"), "x");

        // The daemon died and left the file: replace it.
        drop(listener);
        assert!(path.exists());
        let _listener = bind_socket(&path).unwrap();
        UnixStream::connect(&path).unwrap();
    }

    /// Wraps `TempDir` with conveniences for the fs tests.
    struct TestDir(TempDir);

    impl TestDir {
        fn new() -> Self {
            Self(TempDir::new().unwrap())
        }

        fn conf_path(&self) -> PathBuf {
            self.0.path().join("rogg.conf")
        }

        fn touch(&self, name: &str, contents: &str) {
            fs::write(self.0.path().join(name), contents).unwrap();
        }

        fn exists(&self, name: &str) -> bool {
            self.0.path().join(name).exists()
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.0.path().join(name)).unwrap()
        }
    }

    #[test]
    fn test_write_service_block() {
        let block = "service bgp {\n  asn 65002\n}\n";
        // (name, existing file, expected file after the write)
        let cases = [
            ("no file", None, block.to_string()),
            ("empty file", Some(""), block.to_string()),
            (
                "replace, keep the rest byte for byte",
                Some("# top\nservice ospf {\n  area 0 # x\n}\n\nservice bgp {\n  asn 65001 # old\n}\n# end\n"),
                format!("# top\nservice ospf {{\n  area 0 # x\n}}\n\n{}# end\n", block),
            ),
            (
                "braces in comments and quotes",
                Some("service bgp {\n  # }\n  sys-descr \"a { b\"\n}\n"),
                block.to_string(),
            ),
            (
                "append after other blocks",
                Some("service ospf {\n}"),
                format!("service ospf {{\n}}\n\n{}", block),
            ),
        ];
        for (name, existing, expected) in cases {
            let dir = TestDir::new();
            if let Some(text) = existing {
                dir.touch("rogg.conf", text);
            }
            write_service_block(&dir.conf_path(), "bgp", block, WRITE_LOCK_TIMEOUT).unwrap();
            assert_eq!(dir.read("rogg.conf"), expected, "{}", name);
            match existing {
                Some(text) => assert_eq!(dir.read("rogg.conf.prev"), text, "{}", name),
                None => assert!(!dir.exists("rogg.conf.prev"), "{}", name),
            }
        }
    }

    #[test]
    fn test_write_service_block_unbalanced() {
        let dir = TestDir::new();
        dir.touch("rogg.conf", "service bgp {\n");
        assert!(write_service_block(
            &dir.conf_path(),
            "bgp",
            "service bgp {\n}\n",
            WRITE_LOCK_TIMEOUT
        )
        .is_err());
        assert_eq!(dir.read("rogg.conf"), "service bgp {\n", "file unchanged");
    }

    #[test]
    fn test_write_service_block_lock() {
        let dir = TestDir::new();
        dir.touch("rogg.conf", "service bgp {\n}\n");
        let block = "service bgp {\n  asn 65002\n}\n";
        let held = File::create(dir.0.path().join("rogg.conf.lock")).unwrap();
        held.lock().unwrap();

        // Held by another writer: time out and leave the file alone.
        let err = write_service_block(&dir.conf_path(), "bgp", block, Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(dir.read("rogg.conf"), "service bgp {\n}\n");
        assert!(!dir.exists("rogg.conf.prev"));

        // Released: the write goes through.
        held.unlock().unwrap();
        write_service_block(&dir.conf_path(), "bgp", block, WRITE_LOCK_TIMEOUT).unwrap();
        assert_eq!(dir.read("rogg.conf"), block);

        // The lock is released after the write.
        held.try_lock().unwrap();
    }

    #[test]
    fn test_read_service_block() {
        let dir = TestDir::new();
        assert_eq!(read_service_block(&dir.conf_path(), "bgp").unwrap(), None);
        dir.touch(
            "rogg.conf",
            "service ospf {\n}\nservice bgp {\n  asn 1\n}\n",
        );
        assert_eq!(
            read_service_block(&dir.conf_path(), "bgp")
                .unwrap()
                .as_deref(),
            Some("service bgp {\n  asn 1\n}\n")
        );
        assert_eq!(read_service_block(&dir.conf_path(), "rib").unwrap(), None);
    }

    #[test]
    fn test_config_hash() {
        assert_eq!(config_hash("a"), config_hash("a"));
        assert_ne!(config_hash("a"), config_hash("b"));
        assert_eq!(config_hash("").len(), 16);
    }
}
