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

use std::process::Command;

// rogg-bgpd reports its own name, and the old bgpggd name runs it with a
// notice.
#[test]
fn test_daemon_names() {
    let cases = [
        (env!("CARGO_BIN_EXE_rogg-bgpd"), ""),
        (env!("CARGO_BIN_EXE_bgpggd"), "bgpggd is now rogg-bgpd"),
    ];
    for (bin, want_stderr) in cases {
        let output = Command::new(bin).arg("--version").output().unwrap();
        assert!(output.status.success(), "{bin}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with("rogg-bgpd "), "{bin}: {stdout}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(want_stderr), "{bin}: {stderr}");
    }
}
