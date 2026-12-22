#!/usr/bin/env python3
"""bench/nethogscompare.py CLIFR OUTDIR [TZ] [--dev-alias PORT=BRIDGE...]: compare the screens of
bench/nethogscheck.sh with clifr's nethogs at the same moment and width.

The values differ (nethogs: the last 5 s; clifr: a sample interval), so each
number of the form 123.456 is masked to its width; the caption, the column
titles and the TOTAL line must then be the same, and every process line of a
PID on both screens (the lines' order follows the values). On a host with
bridged VMs nethogs sees a guest's packets on the bridge and on its tap port
and names the device it saw first: --dev-alias vnet1=virbr0 takes the port's
name as the bridge's."""
import os, re, subprocess, sys

argv = sys.argv[1:]
alias = {}
while "--dev-alias" in argv:
    i = argv.index("--dev-alias")
    a, b = argv[i + 1].split("=")
    alias[a] = b
    del argv[i:i + 2]
clifr, out = argv[0], argv[1]
env = dict(os.environ)
if len(argv) > 2:
    env["TZ"] = argv[2]
# A right-aligned %11.3f field: where it ends is the layout, not its width.
num = re.compile(r" *-?\d+\.\d{3}")
def mask(l):
    for a, b in alias.items():
        l = re.sub(r"(?<= )" + re.escape(a) + r"( +)", lambda m: b + " " * max(1, len(a) + len(m.group(1)) - len(b)), l)
    return num.sub(lambda m: "#" * len(m.group()), l.rstrip())

def lines(text):
    return [mask(l) for l in text.splitlines() if l.strip() and not l.startswith("#")]

def split(ls):
    fixed, procs = [], {}
    for l in ls:
        m = re.match(r"\s*(\d+|\?) ", l)
        if m and not l.lstrip().startswith("PID") and not l.lstrip().startswith("TOTAL"):
            procs[m.group(1)] = l
        else:
            fixed.append(l)
    return fixed, procs

rc = 0
for f in sorted(os.listdir(out)):
    if not f.endswith(".time"):
        continue
    name = f[:-5]
    rd = lambda ext: open(os.path.join(out, name + ext)).read().strip()
    args, cols, at = rd(".args"), rd(".cols"), rd(".time")
    e = dict(env, COLUMNS=cols)
    p = subprocess.run([clifr, "--data-dir", os.path.join(out, "rec"), "--at", at, "nethogs " + args],
                       capture_output=True, text=True, env=e)
    if p.returncode:
        print(f"== {name}: clifr failed: {p.stderr.strip().splitlines()[-1:]}")
        rc = 1
        continue
    rf, rp = split(lines(rd(".txt")))
    cf, cp = split(lines(p.stdout))
    both = sorted(set(rp) & set(cp))
    bad = [(k, rp[k], cp[k]) for k in both if rp[k] != cp[k]]
    ok = rf == cf and not bad
    print(f"== {name} (nethogs {args}, {cols} columns): {'same' if ok else 'DIFFERENT'}; "
          f"{len(both)} processes on both, {len(set(rp) - set(cp))} only nethogs's, {len(set(cp) - set(rp))} only clifr's")
    if rf != cf:
        rc = 1
        for a, b in zip(rf + [""] * len(cf), cf + [""] * len(rf)):
            if a != b:
                print(f"  real : {a!r}\n  clifr: {b!r}")
    for k, a, b in bad:
        rc = 1
        print(f"  pid {k}\n  real : {a!r}\n  clifr: {b!r}")
sys.exit(rc)
