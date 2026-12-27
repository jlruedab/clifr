// Parts of this file follow lsof 4.99's C code (Purdue, permissive): see LICENSING.md and
// packaging/notices/lsof.txt.

package query

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"clifr/internal/store"
)

// LsofRow is one open file as `lsof -n -P` shows it (without DEVICE and
// SIZE/OFF, which clifr does not record).
type LsofRow struct {
	Command   string `json:"command"`
	PID       int    `json:"pid"`
	User      string `json:"user"`
	FD        string `json:"fd"`
	Lock      string `json:"lock,omitempty"` // lsof's lock letter: W/R whole file, w/r part of it (at --at only)
	Type      string `json:"type"`
	Node      string `json:"node"`
	Name      string `json:"name"`
	Deleted   bool   `json:"deleted,omitempty"`
	FirstSeen int64  `json:"first_seen_ms,omitempty"`
	LastSeen  int64  `json:"last_seen_ms,omitempty"`
	SockInode int64  `json:"-"` // inet sockets: lsof shows it as NODE when it cannot resolve the socket
	fdNum     int
}

type LsofOptions struct {
	PID      int  // 0 = all
	InetOnly bool // -i
}

var lsofTCPStates = map[int]string{1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1",
	5: "FIN_WAIT2", 6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING"}

func fdLabel(fd int, mode string) string {
	switch fd {
	case -1:
		return "cwd"
	case -2:
		return "rtd"
	case -3:
		return "txt"
	}
	return strconv.Itoa(fd) + mode
}

// lsofLocks sets each file's lock letter as lsof's get_locks and check_lock
// do from /proc/locks (recorded at the system sample at or before t): a lock
// that is not a blocked request, held by the file's process (by pid: an OFD
// lock, pid -1, never; a FLOCK lock only on its taker's own fds) on the
// file's inode; W or R from 0 to EOF, else w or r. With several, lsof keeps
// the one whose first line comes last. The device is not compared: clifrd
// does not record a held file's device.
func lsofLocks(db *store.DB, t int64, rows []LsofRow) {
	lines, _, ok, err := FileAt(db, "locks", t)
	if err != nil || !ok {
		return
	}
	lock := map[string]string{}
	seen := map[string]bool{}
	for _, l := range lines {
		lock1, _, _ := strings.Cut(l, "\t")
		f := strings.Fields(lock1)
		if len(f) < 7 || f[0] == "->" {
			continue
		}
		var c string
		switch f[2] {
		case "READ":
			c = "r"
		case "WRITE":
			c = "w"
		default:
			continue
		}
		if f[3] == "-1" {
			continue
		}
		i := strings.LastIndexByte(f[4], ':')
		if i < 0 {
			continue
		}
		if f[5] == "0" && (f[6] == "EOF" || f[6] == "2147483647") { // lsof's OFFSET_MAX: 0x7fffffff
			c = strings.ToUpper(c)
		}
		key := f[3] + " " + f[4][i+1:]
		if !seen[key+" "+c] {
			seen[key+" "+c] = true
			lock[key] = c
		}
	}
	if len(lock) == 0 {
		return
	}
	for i := range rows {
		r := &rows[i]
		if r.Node == "" || r.SockInode != 0 {
			continue
		}
		if c, ok := lock[strconv.Itoa(r.PID)+" "+r.Node]; ok {
			r.Lock = c
		}
	}
}

// lsofAddr formats an endpoint as lsof -n -P: "*" for a wildcard address,
// IPv6 in brackets.
func lsofAddr(a string, port int) string {
	ip, err := netip.ParseAddr(a)
	host := a
	if err == nil {
		if ip.Is4In6() {
			// lsof prints an IPv4-mapped address as IPv4 (TYPE stays IPv6):
			// a dual-stack socket's IPv4 peer, "192.168.1.12:1716".
			ip = ip.Unmap()
			host = ip.String()
		}
		switch {
		case ip.IsUnspecified():
			host = "*"
		case ip.Is6():
			host = "[" + a + "]"
		}
	}
	p := "*"
	if port != 0 {
		p = strconv.Itoa(port)
	}
	return host + ":" + p
}

func inetName(proto, la string, lp int, ra string, rp int, state int) string {
	name := lsofAddr(la, lp)
	if rp != 0 {
		name += "->" + lsofAddr(ra, rp)
	}
	if proto == "tcp" {
		name += " (" + lsofTCPStates[state] + ")"
	}
	return name
}

func lsofCommand(comm string) string {
	comm = LsofSafe(comm) // then cut, as lsof prints it
	if len(comm) > 9 {
		return comm[:9]
	}
	return comm
}

// LsofAt reconstructs lsof at t. Open files come from the latest full fd
// walk at or before t (sfd); inet sockets come from socket ownership at the
// latest sample s, which is refreshed every interval. Only processes alive at
// s are listed.
func LsofAt(db *store.DB, t int64, o LsofOptions) (rows []LsofRow, s, sfd int64, err error) {
	rows, s, sfd, err = lsofAt(db, t, o)
	if err == nil {
		lsofLocks(db, t, rows)
	}
	if err == nil && StyleAt(db, t).LsofNoUnixState {
		for i := range rows {
			if rows[i].Type == "unix" {
				rows[i].Name = unixState(rows[i].Name)
			}
		}
	}
	if err == nil && StyleAt(db, t).LsofUDPState {
		for i := range rows {
			if rows[i].Node == "UDP" && strings.Contains(rows[i].Name, "->") {
				rows[i].Name += " (ESTABLISHED)"
			}
		}
	}
	return rows, s, sfd, err
}

func lsofAt(db *store.DB, t int64, o LsofOptions) (rows []LsofRow, s, sfd int64, err error) {
	if FDsHeld(db) {
		return lsofHeld(db, t, o)
	}
	if s, err = SnapshotAt(db, t, false); err != nil {
		return
	}
	if sfd, err = SnapshotAt(db, t, true); err != nil {
		return
	}
	pidCond := ""
	args := []any{s, sfd, openEnd}
	if o.PID != 0 {
		pidCond = " AND p.pid = ?4"
		args = append(args, o.PID)
	}
	if !o.InetOnly {
		q := `SELECT p.comm, p.pid, p.uid, f.fd, f.target, COALESCE(f.ftype,''), COALESCE(f.mode,''),
		             COALESCE(f.name, ''), f.deleted, COALESCE(f.node, 0)
		      FROM open_files f JOIN processes p ON p.id = f.proc_id
		      WHERE f.first_seen <= ?2 AND COALESCE(f.last_seen, ?3) >= ?2
		        AND p.first_seen <= ?1 AND COALESCE(p.last_seen, ?3) >= ?1` + pidCond
		r, err2 := db.Query(q, args...)
		if err2 != nil {
			return nil, 0, 0, err2
		}
		for r.Next() {
			var x LsofRow
			var comm, target, mode, name string
			var uid, del int
			var node int64
			if err = r.Scan(&comm, &x.PID, &uid, &x.fdNum, &target, &x.Type, &mode, &name, &del, &node); err != nil {
				r.Close()
				return
			}
			x.Command, x.User, x.FD = lsofCommand(comm), UserName(uid, false), fdLabel(x.fdNum, mode)
			x.Deleted = del == 1
			x.Name = target
			if name != "" {
				x.Name = name
			}
			if node != 0 {
				x.Node = strconv.FormatInt(node, 10)
			} else if ino, ok := strings.CutPrefix(target, "socket:["); ok {
				x.Node = strings.TrimSuffix(ino, "]")
			}
			packetNode(&x)
			rows = append(rows, x)
		}
		r.Close()
	}
	q := `SELECT p.comm, p.pid, p.uid, o.fd, k.proto, k.family, k.laddr, k.lport, k.raddr, k.rport,
	             COALESCE((SELECT state FROM sock_samples WHERE sock_id = k.id AND ts <= ?1 ORDER BY ts DESC LIMIT 1), 0), k.inode
	      FROM sock_owners o JOIN sockets k ON k.id = o.sock_id JOIN processes p ON p.id = o.proc_id
	      WHERE o.first_seen <= ?1 AND COALESCE(o.last_seen, ?3) >= ?1` + pidCond
	if TCPFromEvents(db) {
		// TCP sockets held at t exactly (events); UDP from the keyframe.
		s = t
		args = []any{t, KeyframeAt(db, t), openEnd}
		if o.PID != 0 {
			args = append(args, o.PID)
		}
		q = `SELECT p.comm, c.pid, p.uid, c.fd, 'tcp', c.family, c.laddr, c.lport, c.raddr, c.rport,
		            COALESCE((SELECT x.new_state FROM tcp_transitions x WHERE x.conn_id = c.id AND x.ts <= ?1
		                      ORDER BY x.ts DESC, x.seq DESC LIMIT 1), c.first_state), c.inode
		     FROM tcp_conns c JOIN ` + procByKey + ` p ON p.pid = c.pid AND p.start_time = c.start_time
		     WHERE c.pid <> 0 AND c.fd >= 0 AND c.open_ts <= ?1
		       AND (c.close_ts > ?1 OR (c.close_ts IS NULL AND c.last_seen >= ?1))
		       AND (c.owner_until IS NULL OR c.owner_until > ?1)` + pidCond + `
		     UNION ALL
		     SELECT p.comm, k.pid, p.uid, k.fd, 'udp', k.family, k.laddr, k.lport, k.raddr, k.rport, k.state, k.inode
		     FROM tcp_keyframes k JOIN ` + procByKey + ` p ON p.pid = k.pid AND p.start_time = k.start_time
		     WHERE k.ts = ?2 AND k.proto = 'udp' AND k.pid <> 0 AND k.fd >= 0` + strings.ReplaceAll(pidCond, "p.pid", "k.pid")
	}
	r, err := db.Query(q, args...)
	if err != nil {
		return
	}
	defer r.Close()
	for r.Next() {
		var x LsofRow
		var comm, proto, la, ra string
		var uid, fam, lp, rp, st int
		if err = r.Scan(&comm, &x.PID, &uid, &x.fdNum, &proto, &fam, &la, &lp, &ra, &rp, &st, &x.SockInode); err != nil {
			return
		}
		x.Command, x.User, x.FD = lsofCommand(comm), UserName(uid, false), fdLabel(x.fdNum, "u")
		x.Type = "IPv" + strconv.Itoa(fam)
		x.Node = strings.ToUpper(proto)
		x.Name = inetName(proto, la, lp, ra, rp, st)
		rows = append(rows, x)
	}
	sortLsof(rows)
	return rows, s, sfd, r.Err()
}

// packetNode: a packet socket's recorded name is lsof's NODE and NAME,
// "PROTO type=SOCK_DGRAM" (procfs.PacketName): lsof puts the protocol in the
// NODE column (and the inode in DEVICE, which clifr does not print).
func packetNode(x *LsofRow) {
	if x.Type != "pack" {
		return
	}
	if proto, name, ok := strings.Cut(x.Name, " "); ok {
		x.Node, x.Name = proto, name
	}
}

func sortLsof(rows []LsofRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.fdNum != b.fdNum {
			return a.fdNum < b.fdNum // cwd(-1), rtd(-2), txt(-3) sort first
		}
		// Over a range one fd number holds many files in turn.
		if a.FirstSeen != b.FirstSeen {
			return a.FirstSeen < b.FirstSeen
		}
		return a.Name < b.Name
	})
}

// LsofRange lists files and inet sockets held at any time in [from, to].
func LsofRange(db *store.DB, from, to int64, o LsofOptions) ([]LsofRow, error) {
	pidCond := ""
	args := []any{from, to, openEnd}
	if o.PID != 0 {
		pidCond = " AND p.pid = ?4"
		args = append(args, o.PID)
	}
	var rows []LsofRow
	if !o.InetOnly {
		join := `open_files f JOIN processes p ON p.id = f.proc_id`
		if FDsHeld(db) {
			join = `fds_held f JOIN ` + procByKey + ` p ON p.pid = f.pid AND p.start_time = f.start_time`
		}
		r, err := db.Query(`SELECT p.comm, p.pid, p.uid, f.fd, f.target, COALESCE(f.ftype,''), COALESCE(f.mode,''),
		       COALESCE(f.name,''), f.deleted, COALESCE(f.node, 0), f.first_seen, COALESCE(f.last_seen, ?3)
		  FROM `+join+`
		  WHERE f.first_seen <= ?2 AND COALESCE(f.last_seen, ?3) >= ?1`+pidCond, args...)
		if err != nil {
			return nil, err
		}
		for r.Next() {
			var x LsofRow
			var comm, target, mode, name string
			var uid, del int
			var node int64
			if err := r.Scan(&comm, &x.PID, &uid, &x.fdNum, &target, &x.Type, &mode, &name, &del, &node, &x.FirstSeen, &x.LastSeen); err != nil {
				r.Close()
				return nil, err
			}
			x.Command, x.User, x.FD, x.Deleted, x.Name = lsofCommand(comm), UserName(uid, false), fdLabel(x.fdNum, mode), del == 1, target
			if node != 0 {
				x.Node = strconv.FormatInt(node, 10)
			}
			if name != "" {
				x.Name = name
			}
			packetNode(&x)
			rows = append(rows, x)
		}
		r.Close()
	}
	q := `SELECT p.comm, p.pid, p.uid, o.fd, k.proto, k.family, k.laddr, k.lport, k.raddr, k.rport,
	       COALESCE((SELECT state FROM sock_samples WHERE sock_id = k.id AND ts <= ?2 ORDER BY ts DESC LIMIT 1), 0),
	       o.first_seen, COALESCE(o.last_seen, ?3)
	  FROM sock_owners o JOIN sockets k ON k.id = o.sock_id JOIN processes p ON p.id = o.proc_id
	  WHERE o.first_seen <= ?2 AND COALESCE(o.last_seen, ?3) >= ?1` + pidCond
	if TCPFromEvents(db) {
		// TCP sockets from events: held by their owner from the open until
		// the application's close (exact times). UDP is only in keyframes.
		q = `SELECT p.comm, p.pid, p.uid, c.fd, 'tcp', c.family, c.laddr, c.lport, c.raddr, c.rport,
		       COALESCE((SELECT x.new_state FROM tcp_transitions x WHERE x.conn_id = c.id
		                   AND x.ts <= ?2 AND x.ts < COALESCE(c.owner_until, c.close_ts, ?3)
		                 ORDER BY x.ts DESC, x.seq DESC LIMIT 1), c.first_state),
		       c.open_ts, COALESCE(c.owner_until, c.close_ts, c.last_seen, ?3)
		  FROM tcp_conns c JOIN ` + procByKey + ` p ON p.pid = c.pid AND p.start_time = c.start_time
		  WHERE c.pid <> 0 AND c.fd >= 0 AND c.open_ts <= ?2
		    AND COALESCE(c.owner_until, c.close_ts, c.last_seen, ?3) >= ?1` + pidCond
	}
	r, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	for r.Next() {
		var x LsofRow
		var comm, proto, la, ra string
		var uid, fam, lp, rp, st int
		if err := r.Scan(&comm, &x.PID, &uid, &x.fdNum, &proto, &fam, &la, &lp, &ra, &rp, &st, &x.FirstSeen, &x.LastSeen); err != nil {
			return nil, err
		}
		x.Command, x.User, x.FD = lsofCommand(comm), UserName(uid, false), fdLabel(x.fdNum, "u")
		x.Type, x.Node, x.Name = "IPv"+strconv.Itoa(fam), strings.ToUpper(proto), inetName(proto, la, lp, ra, rp, st)
		rows = append(rows, x)
	}
	// Still-open rows: show the last sample that saw them instead of "open".
	lastAny, _ := SnapshotAt(db, to, false)
	lastFD, _ := SnapshotAt(db, to, true)
	for i := range rows {
		if rows[i].LastSeen == openEnd {
			rows[i].LastSeen = lastFD
			if rows[i].Node == "TCP" || rows[i].Node == "UDP" {
				rows[i].LastSeen = lastAny
			}
		}
	}
	sortLsof(rows)
	return rows, r.Err()
}

func PrintLsof(w io.Writer, rows []LsofRow, withTimes bool) {
	wc, wu, wn := len("COMMAND"), len("USER"), len("NODE")
	for _, r := range rows {
		wc, wu, wn = max(wc, len(r.Command)), max(wu, len(r.User)), max(wn, len(r.Node))
	}
	prefix := func(first, last string) string {
		if !withTimes {
			return ""
		}
		return fmt.Sprintf("%-19s %-19s ", first, last)
	}
	// FD: the descriptor and its mode, then lsof's slot for the lock letter.
	fmt.Fprintf(w, "%s%-*s %7s %-*s %5s  %7s %*s %s\n", prefix("FIRST_SEEN", "LAST_SEEN"),
		wc, "COMMAND", "PID", wu, "USER", "FD", "TYPE", wn, "NODE", "NAME")
	for _, r := range rows {
		lock := r.Lock
		if lock == "" {
			lock = " "
		}
		fmt.Fprintf(w, "%s%-*s %7d %-*s %5s%s %7s %*s %s\n", prefix(FormatMS(r.FirstSeen), FormatMS(r.LastSeen)),
			wc, r.Command, r.PID, wu, r.User, r.FD, lock, r.Type, wn, r.Node, LsofSafe(r.Name))
	}
}
