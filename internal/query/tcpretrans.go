// clifr tcpretrans follows BCC's tools/tcpretrans.py (Copyright 2016 Netflix,
// Inc., Apache-2.0; packaging/notices/bcc.txt), releases 0.18 to 0.36.

package query

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"

	"clifr/internal/store"
)

// RetransLine is one retransmit or tail loss probe (schema 18's tcp_retrans).
type RetransLine struct {
	TS    int64  `json:"ts_ms"`
	PID   int    `json:"pid"` // the process running when it was sent (0: none, a timer)
	IP    int    `json:"ip"`  // the socket's family: 4 or 6 (an IPv4-mapped connection on an IPv6 socket is 6)
	LAddr string `json:"laddr"`
	LPort int    `json:"lport"`
	RAddr string `json:"raddr"`
	RPort int    `json:"rport"`
	State string `json:"state"` // the socket's state, as tcpretrans names it
	TLP   bool   `json:"tlp"`   // a tail loss probe (-l), else a retransmit
	Seq   uint32 `json:"seq"`   // the segment's first sequence number (0 for a TLP)
	NetNS uint64 `json:"netns"`
}

// tcpretransStates are BCC's names (bcc/tcp.py, from tcp_states.h).
var tcpretransStates = []string{"", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT",
	"CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RECV"}

// Retransmits returns the retransmits in [from, to] in time order, tail
// loss probes too when tlp.
func Retransmits(db *store.DB, from, to int64, tlp bool) ([]RetransLine, error) {
	q, err := db.Query(`SELECT ts, pid, family, laddr, lport, raddr, rport, state, tlp, seq, netns FROM tcp_retrans
		WHERE ts >= ? AND ts <= ? AND (? OR tlp = 0) ORDER BY ts`, from, to, tlp)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var out []RetransLine
	for q.Next() {
		var l RetransLine
		var state, isTLP int
		var seq int64
		if err := q.Scan(&l.TS, &l.PID, &l.IP, &l.LAddr, &l.LPort, &l.RAddr, &l.RPort, &state, &isTLP, &seq, &l.NetNS); err != nil {
			return nil, err
		}
		l.TLP, l.Seq = isTLP != 0, uint32(seq)
		l.State = strconv.Itoa(state)
		if state > 0 && state < len(tcpretransStates) {
			l.State = tcpretransStates[state]
		}
		out = append(out, l)
	}
	return out, q.Err()
}

// FilterRetrans keeps one family (-4, -6; 0: both).
func FilterRetrans(lines []RetransLine, ip int) []RetransLine {
	if ip == 0 {
		return lines
	}
	var out []RetransLine
	for _, l := range lines {
		if l.IP == ip {
			out = append(out, l)
		}
	}
	return out
}

// RetransOpts are tcpretrans's output options.
type RetransOpts struct {
	Sequence, Count bool // -s, -c
}

// PrintTcpretrans prints lines as tcpretrans does, by the BCC release
// (style "0.18": PID 6 wide and no -s; the others alike): the header line, then
// one line per event, or with -c the counts per flow (what it prints at
// Ctrl-C).
func PrintTcpretrans(w io.Writer, lines []RetransLine, o RetransOpts, style string, clock func(int64) string) {
	fmt.Fprintln(w, "Tracing retransmits ... Hit Ctrl-C to end")
	if o.Count {
		printRetransCounts(w, lines)
		return
	}
	pidW := 7
	if style == "0.18" && !o.Sequence {
		pidW = 6
	}
	fmt.Fprintf(w, "%-8s %-*s %-2s %-20s %1s> %-20s", "TIME", pidW, "PID", "IP", "LADDR:LPORT", "T", "RADDR:RPORT")
	if o.Sequence {
		fmt.Fprintf(w, " %-12s %-10s\n", "STATE", "SEQ")
	} else {
		fmt.Fprintf(w, " %-4s\n", "STATE")
	}
	for _, l := range lines {
		t := "R"
		if l.TLP {
			t = "L"
		}
		fmt.Fprintf(w, "%-8s %-*d %-2d %-20s %1s> %-20s", clock(l.TS), pidW, l.PID, l.IP,
			l.LAddr+":"+strconv.Itoa(l.LPort), t, l.RAddr+":"+strconv.Itoa(l.RPort))
		if o.Sequence {
			fmt.Fprintf(w, " %-12s %d\n", l.State, l.Seq)
		} else {
			fmt.Fprintf(w, " %s\n", l.State)
		}
	}
}

// printRetransCounts: tcpretrans -c's table, IPv4 flows then IPv6 ones,
// each by count ascending (its sort is stable over the BPF hash's order,
// which clifr cannot know: ties come in the order of their first event).
func printRetransCounts(w io.Writer, lines []RetransLine) {
	fmt.Fprintf(w, "\n%-25s %-25s %-10s\n", "LADDR:LPORT", "RADDR:RPORT", "RETRANSMITS")
	type flow struct {
		ip           int
		laddr, raddr string
		lport, rport int
	}
	for _, ip := range []int{4, 6} {
		var order []flow
		n := map[flow]int{}
		for _, l := range lines {
			if l.IP != ip {
				continue
			}
			f := flow{l.IP, l.LAddr, l.RAddr, l.LPort, l.RPort}
			if n[f] == 0 {
				order = append(order, f)
			}
			n[f]++
		}
		slices.SortStableFunc(order, func(a, b flow) int { return cmp.Compare(n[a], n[b]) })
		for _, f := range order {
			fmt.Fprintf(w, "%-20s <-> %-20s %10d\n", fmt.Sprintf("[%s]#%d", f.laddr, f.lport), fmt.Sprintf("[%s]#%d", f.raddr, f.rport), n[f])
		}
	}
}

// RetransLost is the retransmit events lost in [from, to] (the kernel's
// buffer was full; the budget's shedding is BudgetNote's).
func RetransLost(db *store.DB, from, to int64) int64 {
	var n int64
	db.QueryRow(`SELECT COALESCE(sum(dropped), 0) FROM recorder_stats WHERE source = 'tcp_retrans' AND ts >= ? AND ts <= ?`,
		from, to).Scan(&n)
	return n
}
