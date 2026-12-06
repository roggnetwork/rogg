#!/usr/bin/env python3
# Benchmark only: copy cross-built test binaries out of cargo's JSON output.
import json, os, shutil, sys

msgs, target_debug, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(f"{out}/bin")
for name in ("bgpggd", "ggsh"):
    shutil.copy2(f"{target_debug}/{name}", f"{out}/bin/{name}")
count = 0
for line in open(msgs):
    if not line.startswith("{"):
        continue
    m = json.loads(line)
    if m.get("reason") != "compiler-artifact" or not m["profile"]["test"] or not m.get("executable"):
        continue
    # Paths are inside the cross container; keep the part under debug/.
    rel = m["executable"].split("/x86_64-unknown-freebsd/debug/", 1)[1]
    pkg = os.path.basename(os.path.dirname(m["manifest_path"]))
    os.makedirs(f"{out}/tests/{pkg}", exist_ok=True)
    shutil.copy2(f"{target_debug}/{rel}", f"{out}/tests/{pkg}/{os.path.basename(rel)}")
    count += 1
print(f"packed {count} test binaries")
