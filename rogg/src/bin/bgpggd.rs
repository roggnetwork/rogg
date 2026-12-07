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

//! Old name of rogg-bgpd, kept for one release so existing scripts and
//! units keep working. Runs rogg-bgpd from the same directory with the same
//! arguments.

use std::env;
use std::os::unix::process::CommandExt;
use std::process::{self, Command};

const NEW_NAME: &str = "rogg-bgpd";

fn main() {
    eprintln!("bgpggd is now {NEW_NAME}. The bgpggd name will be removed in the next release.");
    let bin = match env::current_exe() {
        Ok(exe) => exe.with_file_name(NEW_NAME),
        Err(err) => {
            eprintln!("Error: can't find {NEW_NAME}: {err}");
            process::exit(1);
        }
    };
    // exec only returns on failure.
    let err = Command::new(&bin).args(env::args_os().skip(1)).exec();
    eprintln!("Error: failed to run {}: {err}", bin.display());
    process::exit(1);
}
