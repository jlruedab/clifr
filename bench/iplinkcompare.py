#!/usr/bin/env python3
"""bench/iplinkcompare.py CLIFR DIR...: compare clifr's ip -d link and address
with the real ones bench/iplinkcheck.sh saved. Bridge timers, the learned
count, statistics and lifetimes move between sample and command: their numbers
are not compared (layout is)."""
import re, subprocess, sys
from datetime import datetime, timezone

clifr, bad = sys.argv[1], 0
CASES = {"link.txt": "ip -d link", "link-s.txt": "ip -s -s -d link", "addr.txt": "ip -d address",
         "link-ckbr0.txt": "ip -d link show dev ckbr0"}


def norm(s, stats):
    s = re.sub(r"(_timer) +\d+\.\d\d", r"\1 T", s)
    s = re.sub(r"(_lft) \d+sec", r"\1 N", s)
    if stats:  # the counter lines: columns move with the numbers
        s = re.sub(r"(?m)^ +[\d ]+$", "    COUNTERS", s)
        s = re.sub(r"(?m)^( +[RT]X[^\n]*)$", lambda m: " ".join(m[1].split()), s)
    return s


for d in sys.argv[2:]:
    t = float(open(d + "/when.txt").read())
    at = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    for f, cmd in CASES.items():
        real = open(f"{d}/{f}").read()
        r = subprocess.run([clifr, "--data-dir", d + "/rec", "--at", at, cmd], capture_output=True, text=True, env={"TZ": "UTC", "PATH": "/usr/bin:/bin"})
        got = r.stdout
        a, b = (norm(x, "-s" in cmd).split("\n") for x in (real, got))
        a = [x for x in a if not x.startswith("#")]
        b = [x for x in b if not x.startswith("#")]
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y]
        ok = not diff and len(a) == len(b)
        print(f"{d} {cmd}: {'same' if ok else 'DIFFERENT'} ({len(a)} lines)")
        if not ok:
            bad += 1
            print(f"  lines: real {len(a)}, clifr {len(b)}; stderr: {r.stderr.strip()[:300]}")
            for i, x, y in diff[:12]:
                print(f"  {i + 1} real : {x[:400]!r}\n  {i + 1} clifr: {y[:400]!r}")
sys.exit(bad > 0)
