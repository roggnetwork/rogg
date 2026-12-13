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

// rogg.conf text. The parser must reject bad input, never panic; printing
// a parsed config and parsing it again gives the same config (the daemon
// rewrites rogg.conf this way); building the BGP config must not panic, and
// the printed text must build exactly when the original does.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rogg::conf::bgp::BgpConfig;
use rogg::conf::language::parse;
use rogg_fuzz::check;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let built = BgpConfig::from_conf_str(text);
    let Ok(root) = parse(text) else {
        return;
    };
    let printed = root.to_string();
    let again = parse(&printed);
    // One id per kind of parse error, digits and quoted tokens dropped: one
    // per printer bug.
    let id = match &again {
        Ok(_) => "conf-roundtrip:differs".to_string(),
        Err(err) => {
            let mut in_quote = false;
            let kind: String = err
                .message
                .chars()
                .filter(|c| {
                    if *c == '\'' {
                        in_quote = !in_quote;
                        return false;
                    }
                    !in_quote && !c.is_ascii_digit()
                })
                .take(40)
                .collect();
            format!(
                "conf-roundtrip:{}",
                kind.trim()
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
            )
        }
    };
    check!(
        &id,
        again.as_ref().ok() == Some(&root),
        "printed config parses differently: {again:?}\nprinted:\n{printed}"
    );
    let rebuilt = BgpConfig::from_conf_str(&printed);
    check!(
        "conf-build",
        built.is_ok() == rebuilt.is_ok(),
        "config builds {} but its printed form builds {}\nprinted:\n{printed}",
        if built.is_ok() { "ok" } else { "with an error" },
        match &rebuilt {
            Ok(_) => "ok".to_string(),
            Err(err) => format!("with an error: {err}"),
        }
    );
});
