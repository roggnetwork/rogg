#!/usr/bin/env python3
# Benchmark only: collect test binaries from cargo's JSON output.
# Usage: bench-pack-tests.py <cargo.json> <profile-dir> <marker> <out>
# Paths from cross are inside its container; everything after <marker>
# is resolved under <profile-dir>.
import json, os, shutil, sys

msgs, profile_dir, marker, out = sys.argv[1:5]
count = 0
for line in open(msgs):
    if not line.startswith("{"):
        continue
    m = json.loads(line)
    if m.get("reason") != "compiler-artifact" or not m["profile"]["test"] or not m.get("executable"):
        continue
    exe = m["executable"]
    if not os.path.exists(exe):
        exe = os.path.join(profile_dir, exe.split(marker, 1)[1])
    pkg = os.path.basename(os.path.dirname(m["manifest_path"]))
    os.makedirs(f"{out}/tests/{pkg}", exist_ok=True)
    shutil.copy2(exe, f"{out}/tests/{pkg}/{os.path.basename(exe)}")
    count += 1
os.makedirs(f"{out}/bin", exist_ok=True)
for name in ("bgpggd", "ggsh"):
    shutil.copy2(f"{profile_dir}/{name}", f"{out}/bin/{name}")
print(f"packed {count} test binaries")
