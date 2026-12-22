#!/bin/bash
# bench/nethogscheck.sh: record with clifrd while capturing real nethogs
# screens and nethogs -t at verify checkpoints, for bench/nethogscompare.py
# and clifr verify (run as root, on the host to check).
#
#   bench/nethogscheck.sh CLIFRD OUTDIR ECHOHOST
#
# Starts CLIFRD (--interval 5s, --verify-every 30s: clifrd runs nethogs -t -v 2
# in the background at each checkpoint) into OUTDIR/rec, sends steady traffic
# to the echo server on ECHOHOST port 9000 (bench/results/nethogs-measure-*/
# echo.py: a bulk stream and small echoes, and short connections), and
# captures nethogs's screen in a detached tmux pane: the default at 120 and 80
# columns, -v 1, -v 3 -s, -l, -b. OUTDIR/NAME.txt is the screen, NAME.time the
# moment, NAME.args the arguments, NAME.cols the width. Needs tmux, nethogs
# and python3.
set -u
CLIFRD=${1:?clifrd binary}
OUT=${2:?outdir}
PEER=${3:?echo server host}
mkdir -p "$OUT"
L=$(mktemp -d)
cat >"$L/bulk.py" <<'PY'
import socket, sys, threading, time
c = socket.create_connection((sys.argv[1], 9000))
n, secs = int(sys.argv[2]), float(sys.argv[3])
def rd():
    got = 0
    while got < n << 16:
        d = c.recv(1 << 16)
        if not d: break
        got += len(d)
t = threading.Thread(target=rd); t.start()
for _ in range(n):
    c.sendall(b"y" * 65536); time.sleep(secs / n)
t.join(); c.close()
PY
cat >"$L/small.py" <<'PY'
import socket, sys, time
c = socket.create_connection((sys.argv[1], 9000)); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
end = time.time() + float(sys.argv[2])
while time.time() < end:
    c.sendall(b"x" * 100); n = 0
    while n < 100: n += len(c.recv(65536))
    time.sleep(0.002)
c.close()
PY
"$CLIFRD" --config /dev/null --protect-files=false --data-dir "$OUT/rec" --interval 5s --flush-interval 30s \
	--verify-every 30s >"$OUT/clifrd.log" 2>&1 &
CPID=$!
python3 "$L/bulk.py" "$PEER" 2400 200 &
python3 "$L/small.py" "$PEER" 200 &
(for _ in $(seq 1 60); do timeout 1 python3 "$L/small.py" "$PEER" 0.5; sleep 2; done) &
run() { # COLS nethogs-args...
	local cols=$1; shift
	tmux -f /dev/null -L clifrcheck new-session -d -s cap -x "$cols" -y 60 \
		"env -i TERM=screen-256color LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin nethogs $*"
	tmux -L clifrcheck resize-window -t cap -x "$cols" -y 60 2>/dev/null
}
sleep 20 # clifrd's first samples
cap() { # NAME COLS nethogs-args...
	local name=$1 cols=$2; shift 2
	run "$cols" "$@"
	sleep 8
	date '+%Y-%m-%d %H:%M:%S' >"$OUT/$name.time"
	tmux -L clifrcheck capture-pane -p -S 0 -E 59 -t cap >"$OUT/$name.txt"
	tmux -L clifrcheck kill-server 2>/dev/null
	echo "$*" >"$OUT/$name.args"
	echo "$cols" >"$OUT/$name.cols"
	sleep 1
}
cap main 120
cap main80 80
cap kb 120 -v 1
cap mb 120 -v 3 -s
cap cmdline 120 -l
cap base 120 -b
sleep 100 # more verify checkpoints
kill "$CPID"
wait "$CPID"
wait
nethogs -V >"$OUT/version.txt" 2>&1
rm -rf "${L:?}"
