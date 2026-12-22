package verify

import (
	"database/sql"
	"fmt"
	"math"
	"strconv"
	"strings"

	"clifr/internal/query"
	"clifr/internal/store"
)

const nethogsIgnored = "SENT and RECEIVED compared as rates, each over its own window (nethogs refreshes on whole seconds), " +
	"matching within 10% or 4 KiB over the interval (nethogs counts packets as captured, clifr estimates their headers " +
	"from the segment counts: TSO sends count high); a process " +
	"on one side only with at most 4 KiB each way is left out (a connection's first or last packets at the interval's " +
	"edges); nethogs's \"Unknown connection:\" lines"

// compareNethogs compares the second refresh of nethogs -t -v 2 -d INTERVAL
// -c 2 DEVICE... (the bytes since nethogs started, at the checkpoint) with
// clifr's nethogs over the checkpoint sample and the sample nearest
// nethogs's end, on the same devices. unknown TCP (PID 0) is a line like
// the others: nethogs puts there what it could not attribute, clifr what had
// no owner at a sample.
func compareNethogs(db *store.DB, snap snapshot) (Result, error) {
	res := newResult(snap.cmd)
	ignoredFields[snap.cmd] = nethogsIgnored
	var to sql.NullInt64
	if err := db.QueryRow(`SELECT ts FROM samples WHERE skipped = 0 AND ts > ? ORDER BY ABS(ts - ?) LIMIT 1`,
		snap.sampleTS, snap.endTS).Scan(&to); err != nil && err != sql.ErrNoRows {
		return res, err
	}
	if !to.Valid {
		res.example("%s: no process sample after the checkpoint", snap.cmd)
		return res, nil
	}
	f := strings.Fields(snap.cmd)
	o := query.NethogsOpts{Mode: 2}
	for i := 1; i < len(f); i++ {
		switch f[i] {
		case "-t":
		case "-v", "-d", "-c":
			i++
		default:
			o.Devices = append(o.Devices, f[i])
		}
	}
	o.Release = query.NethogsRelease(query.StyleAt(db, to.Int64))
	screens, err := query.Nethogs(db, []int64{snap.sampleTS, to.Int64}, o)
	if err != nil {
		return res, err
	}
	o.Trace = true
	text := render(func(sb *strings.Builder) { query.PrintNethogs(sb, screens, o, query.StyleAt(db, to.Int64), 80) })
	realRows := parseNethogsTrace(snap.output, 1)
	recRows := parseNethogsTrace(text, 1)
	if realRows == nil {
		res.example("%s: no second refresh in nethogs's output", snap.cmd)
		return res, nil
	}
	// Rates, each over its own window: nethogs refreshes on whole seconds of
	// time(), so its interval is 9 to 10 s of a 10 s one, clifr's the
	// samples'.
	const small = 4096
	realSecs := max(float64(snap.endTS-snap.ts)/1000, 1)
	recSecs := float64(to.Int64-snap.sampleTS) / 1000
	near := func(a, b float64) bool { return math.Abs(a-b) <= max(0.10*max(a, b), small/recSecs) }
	num := func(name string, a, b float64) fieldPair {
		a, b = a/realSecs, b/recSecs
		p := fieldPair{name: name, real: strconv.FormatFloat(a, 'f', 0, 64) + " B/s", clifr: strconv.FormatFloat(b, 'f', 0, 64) + " B/s"}
		if near(a, b) {
			p.clifr = p.real
		}
		return p
	}
	churnTo := max(to.Int64, snap.endTS)
	for pid, r := range realRows {
		if snap.ignore[pid] {
			continue
		}
		x, ok := recRows[pid]
		if !ok {
			if r.sent <= small && r.recv <= small {
				continue
			}
			res.Real++
			if pid != 0 && procChurn(db, pid, snap.sampleTS, churnTo) {
				res.ChurnMissing++
				continue
			}
			res.Missing++
			res.example("%s missing pid %d %s (sent %.0f, received %.0f)", snap.cmd, pid, r.name, r.sent, r.recv)
			continue
		}
		res.Real++
		res.Recon++
		res.Matched++
		// nethogs takes the owner of /proc/PID when it first sees the
		// process: 0 when it has already exited.
		res.compare(fmt.Sprintf("%s pid %d", snap.cmd, pid), []fieldPair{{"PROGRAM", r.name, x.name}, {"UID", r.uid, x.uid},
			num("SENT", r.sent, x.sent), num("RECEIVED", r.recv, x.recv)},
			func() bool { return pid != 0 && procChurn(db, pid, snap.sampleTS, churnTo) })
	}
	for pid, x := range recRows {
		if snap.ignore[pid] {
			continue
		}
		if _, ok := realRows[pid]; ok {
			continue
		}
		if x.sent <= small && x.recv <= small {
			continue
		}
		res.Recon++
		if pid != 0 && procChurn(db, pid, snap.sampleTS, churnTo) {
			res.ChurnExtra++
			continue
		}
		res.Extra++
		res.example("%s extra pid %d %s (sent %.0f, received %.0f)", snap.cmd, pid, x.name, x.sent, x.recv)
	}
	return res, nil
}

type nethogsRow struct {
	name, uid  string
	sent, recv float64
}

// parseNethogsTrace reads refresh n (0: the first) of nethogs -t's output:
// "program/PID/UID<TAB>sent<TAB>received" lines by PID (the program may hold
// slashes and, with -l, spaces); PID 0's lines summed as unknown TCP. nil: no
// such refresh.
func parseNethogsTrace(out string, n int) map[int]nethogsRow {
	var rows map[int]nethogsRow
	refresh := -1
	for _, l := range strings.Split(out, "\n") {
		if l == "Refreshing:" {
			refresh++
			if refresh == n {
				rows = map[int]nethogsRow{}
			}
			continue
		}
		if refresh != n {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			continue
		}
		head := f[0]
		i := strings.LastIndexByte(head, '/')
		if i < 0 {
			continue
		}
		uid := head[i+1:]
		head = head[:i]
		j := strings.LastIndexByte(head, '/')
		if j < 0 {
			continue
		}
		pid, err := strconv.Atoi(head[j+1:])
		if err != nil {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		r, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if pid == 0 {
			// unknown TCP, and connections whose socket nethogs found but
			// not its process (named by their addresses): all unattributed.
			u := rows[0]
			rows[0] = nethogsRow{name: "unknown TCP", uid: "0", sent: u.sent + s, recv: u.recv + r}
			continue
		}
		rows[pid] = nethogsRow{name: head[:j], uid: uid, sent: s, recv: r}
	}
	return rows
}
