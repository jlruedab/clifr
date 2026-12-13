// Parts of this file follow systemd's src/basic/process-util.c (LGPL-2.1-or-later), used under the
// GPL-3.0: see LICENSING.md and packaging/notices/systemd.txt.
// kernfsHash reimplements the kernel's kernfs_name_hash formula for
// interoperability (LICENSING.md).

package query

import (
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"clifr/internal/procfs"
	"clifr/internal/store"
)

// CglsProc is one process in a control group.
type CglsProc struct {
	PID     int    `json:"pid"`
	Cgroup  string `json:"cgroup"`
	Command string `json:"command"`
	Kernel  bool   `json:"kernel_thread"`
	pad     int    // NULs after the command line in /proc/<pid>/cmdline
}

// CglsOptions: -l (no line width), -k (kernel threads too), ASCII glyphs
// (systemd's choice for a non-UTF-8 locale), the line width otherwise, and
// the recorded systemd's layout (ToolStyle.SystemdCgls).
type CglsOptions struct {
	Full, Kernel, ASCII bool
	Columns             int
	Style               string
}

// CgroupInfo is what was recorded about a cgroup (the cgroups table).
type CgroupInfo struct {
	Delegate bool
	ID       int64  // 0: not recorded (before the id was)
	Xattrs   string // "name=value" lines
	// TrustedDerived: Xattrs has trusted.* lines derived from their user.*
	// copies (deriveTrusted), not recorded.
	TrustedDerived bool
}

// CglsAt returns the processes of the sample at or before t with their
// systemd cgroup (procfs.SystemdCgroup), and what was recorded about each
// cgroup.
// Processes only seen through events have no cgroup and are left out, as
// are those of recordings before 2026-10-22.
func CglsAt(db *store.DB, t int64) ([]CglsProc, map[string]CgroupInfo, int64, error) {
	s, err := SnapshotAt(db, t, false)
	if err != nil {
		return nil, nil, 0, err
	}
	procs, err := processesAt(db, s, s)
	if err != nil {
		return nil, nil, 0, err
	}
	var out []CglsProc
	for _, p := range procs {
		cg, _, ok := procfs.SystemdCgroup(p.cgroup.String)
		if !ok || !p.state.Valid || !inCgroupProcs(p.state.String, p.threads.Int64) {
			continue
		}
		c := CglsProc{PID: p.pid, Cgroup: cg, Command: p.cmdline, pad: max(int(p.cmdlinePad.Int64), 1),
			// Kernel threads: no command line, and kthreadd or its children.
			Kernel: p.cmdline == "" && (p.pid == 2 || p.ppid == 2)}
		if c.Command == "" || p.state.String == "Z" {
			c.Command = "[" + p.comm + "]"
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil, 0, fmt.Errorf("systemd-cgls: no cgroups recorded at %s (recorded since 2026-10-22)", FormatMS(s))
	}
	info := map[string]CgroupInfo{}
	rows, err := db.Query(`SELECT path, arg_max(delegate, ts), COALESCE(arg_max(cgroup_id, ts), 0), COALESCE(arg_max(xattrs, ts), '')
		FROM cgroups WHERE ts <= ? GROUP BY path`, s)
	if err != nil {
		return nil, nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		var d int
		var ci CgroupInfo
		if err := rows.Scan(&p, &d, &ci.ID, &ci.Xattrs); err != nil {
			return nil, nil, 0, err
		}
		ci.Delegate = d == 1
		info[p] = ci
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}
	deriveTrusted(info)
	return out, info, s, nil
}

// trustedMirrored are the attributes systemd's system manager writes to a
// unit's cgroup twice, as trusted.NAME and user.NAME with the same value
// (systemd 252 and later; seen on RHEL 9 and Ubuntu 26.04, 2026-11-10).
var trustedMirrored = []string{"invocation_id", "delegate"}

// deriveTrusted puts back the trusted.* attributes clifrd could not read.
// Without CAP_SYS_ADMIN (clifrd under its unit) the kernel leaves trusted.*
// names out of listxattr, so the recording has only the user.* copies; then
// no recorded cgroup has a trusted.* name while systemd's user.invocation_id
// is there. In that case the trusted.* copy of each mirrored attribute is
// added after the user.* lines, in their order, as the kernel lists them
// (5.14 and 7.0 alike: user.invocation_id, user.delegate,
// trusted.invocation_id, trusted.delegate). Only for cgroups without a
// delegated ancestor: below one (a user's systemd manager, a container
// runtime) the manager is unprivileged and writes no trusted.* attributes.
// Other trusted.* attributes (systemd-oomd's) have no user.* copy and stay
// missing.
func deriveTrusted(info map[string]CgroupInfo) {
	readable, mirrored := false, false
	for _, ci := range info {
		for _, l := range strings.Split(ci.Xattrs, "\n") {
			if strings.HasPrefix(l, "trusted.") {
				readable = true
			}
			if strings.HasPrefix(l, "user.invocation_id=") {
				mirrored = true
			}
		}
	}
	if readable || !mirrored {
		return
	}
	for p, ci := range info {
		if delegatedAncestor(info, p) {
			continue
		}
		var add []string
		for _, l := range strings.Split(strings.TrimSuffix(ci.Xattrs, "\n"), "\n") {
			name, val, ok := strings.Cut(l, "=")
			if ok && strings.HasPrefix(name, "user.") && slices.Contains(trustedMirrored, strings.TrimPrefix(name, "user.")) {
				add = append(add, "trusted."+strings.TrimPrefix(name, "user.")+"="+val)
			}
		}
		if len(add) > 0 {
			ci.Xattrs = strings.TrimSuffix(ci.Xattrs, "\n") + "\n" + strings.Join(add, "\n") + "\n"
			ci.TrustedDerived = true
			info[p] = ci
		}
	}
}

// delegatedAncestor reports whether a cgroup above cg (not cg itself) is
// delegated.
func delegatedAncestor(info map[string]CgroupInfo, cg string) bool {
	for p := cg; p != "/" && p != "." && p != ""; {
		p = path.Dir(p)
		if info[p].Delegate {
			return true
		}
	}
	return false
}

// TrustedDerived reports whether any cgroup's trusted.* attributes were
// derived from their user.* copies (deriveTrusted).
func TrustedDerived(info map[string]CgroupInfo) bool {
	for _, ci := range info {
		if ci.TrustedDerived {
			return true
		}
	}
	return false
}

// cglsCommand is systemd's pid_get_cmdline for a room of columns (-1: no
// limit): it reads at most room bytes of /proc/<pid>/cmdline (NULs become
// spaces, trailing whitespace is dropped), escapes it for the locale, and
// ends in an ellipsis when the file was longer than that or the escaped text
// does not fit. ascii: the locale is not UTF-8. The escapes are the same in
// systemd 249, 252, 257 and 259 (checked 2026-12-13).
func cglsCommand(p CglsProc, room int, ascii bool) string {
	raw := p.Command + strings.Repeat(" ", p.pad-1) // the NUL padding, as spaces (the final NUL ends it)
	cut := false
	if room >= 0 && len(raw)+1 > room {
		raw, cut = raw[:room], true
	}
	raw = strings.TrimRight(raw, " \t\n\r")
	if ascii {
		return xescape8Bit(raw, room, cut)
	}
	return utf8EscapeNonPrintable(raw, room, cut)
}

// xescape8Bit is systemd's xescape_full with XESCAPE_8_BIT: control
// characters and backslashes as \xNN, every byte from 0x7f on as it is; cut
// to width columns (-1: no limit) with "..." when it does not fit or force is
// set, going back at most two characters (or into an escape) for the dots.
func xescape8Bit(s string, width int, force bool) string {
	dots := 0
	if force {
		dots = 3
	}
	var b strings.Builder
	prev, prev2 := 0, 0
	for i := 0; ; i++ {
		at := b.Len()
		if i == len(s) {
			if !force {
				return b.String()
			}
			break
		}
		u := s[i : i+1]
		if s[i] < ' ' || s[i] == '\\' {
			u = fmt.Sprintf("\\x%02x", s[i])
		}
		if width >= 0 && at+len(u)+dots > width {
			break
		}
		b.WriteString(u)
		prev, prev2 = at, prev
	}
	out := b.String()
	if width < 0 {
		return out + "..."
	}
	c := min(width, 3)
	off := width - c
	for _, n := range []int{len(out), prev, prev2} {
		if n <= off {
			off = n
			break
		}
	}
	return out[:off] + "..."[:c]
}

// utf8EscapeNonPrintable is systemd's utf8_escape_non_printable_full: the
// bytes of control characters as \xNN (tabs and newlines as they are), a
// byte that is not UTF-8 as U+FFFD, the rest unchanged, backslashes too; cut
// to width columns (-1: no limit) with "…".
func utf8EscapeNonPrintable(s string, width int, force bool) string {
	if width == 0 {
		return ""
	}
	var b strings.Builder
	n, prev := 0, 0 // columns so far; the length before the last character
	fits := func(w int) bool { return width < 0 || n+w <= width }
loop:
	for i := 0; ; {
		at := b.Len()
		if i == len(s) {
			if !force {
				return b.String()
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			if !fits(1) {
				break loop
			}
			b.WriteRune(utf8.RuneError)
			n++
		case r < ' ' && r != '\t' && r != '\n' || r >= 0x7f && r <= 0x9f:
			for _, c := range []byte(s[i : i+size]) {
				if !fits(4) {
					break loop
				}
				fmt.Fprintf(&b, "\\x%02x", c)
				n += 4
			}
		default:
			w := 1
			if r == '\t' {
				w = 8
			} else if wideRune(r) {
				w = 2
			}
			if !fits(w) {
				break loop
			}
			b.WriteString(s[i : i+size])
			n += w
		}
		i += size
		prev = at
	}
	out := b.String()
	if !fits(1) {
		out = out[:prev]
	}
	return out + "…"
}

// wideRune reports whether a character takes two columns (the main East
// Asian wide and emoji blocks of Unicode's EastAsianWidth).
func wideRune(r rune) bool {
	for _, b := range [][2]rune{{0x1100, 0x115f}, {0x2e80, 0x303e}, {0x3041, 0x33ff}, {0x3400, 0x4dbf}, {0x4e00, 0xa4cf},
		{0xa960, 0xa97f}, {0xac00, 0xd7a3}, {0xf900, 0xfaff}, {0xfe30, 0xfe6f}, {0xff00, 0xff60}, {0xffe0, 0xffe6},
		{0x1f300, 0x1f64f}, {0x1f900, 0x1f9ff}, {0x20000, 0x3fffd}} {
		if r >= b[0] && r <= b[1] {
			return true
		}
	}
	return false
}

// cglsCommand239 is systemd 239's get_process_cmdline: no escapes, control
// characters (and the NULs between and after the arguments) shown as one
// space before the next printable character; a command shorter than room
// as it is, else cut to room-3 characters, without a trailing space, and
// "...".
func cglsCommand239(cmd string, room int) string {
	var b strings.Builder
	space := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c < 0x20 || c == 0x7f {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteByte(c)
	}
	cmd = strings.TrimRight(b.String(), " ")
	if room < 0 || len(cmd) < room {
		return cmd
	}
	return strings.TrimRight(cmd[:max(room-3, 0)], " ") + "..."
}

// kernfsHash is the kernel's kernfs_name_hash for a name without namespace
// (64-bit kernels since 4.7): cgroupfs lists a directory's entries in this
// order, and systemd-cgls shows them as listed.
func kernfsHash(name string) uint32 {
	var h uint64
	for i := 0; i < len(name); i++ {
		c := uint64(name[i])
		h = (h + c<<4 + c>>4) * 11
	}
	x := uint32((h * 0x61C8864680B583EB) >> 32)
	x &= 0x7fffffff
	if x < 2 {
		x += 2
	}
	if x >= 0x7fffffff {
		x = 0x7fffffff - 1
	}
	return x
}

type cgNode struct {
	name     string
	procs    []CglsProc
	children map[string]*cgNode
}

// PrintCgls prints the tree as systemd-cgls without arguments: "CGroup /:",
// the root slice, then each cgroup with processes below it (empty ones
// left out), its processes first (sorted by PID), then its children in
// cgroupfs order. Delegated cgroups end in an ellipsis. Older systemd
// versions (o.Style): "Control group /:" and no mark (239, 249: a space
// after each name), or also each cgroup's id and attributes (252).
func PrintCgls(w io.Writer, procs []CglsProc, info map[string]CgroupInfo, o CglsOptions) {
	root := &cgNode{name: "/", children: map[string]*cgNode{}}
	for _, p := range procs {
		if p.Kernel && !o.Kernel {
			continue
		}
		n := root
		for _, part := range strings.Split(strings.Trim(p.Cgroup, "/"), "/") {
			if part == "" {
				continue
			}
			c := n.children[part]
			if c == nil {
				c = &cgNode{name: part, children: map[string]*cgNode{}}
				n.children[part] = c
			}
			n = c
		}
		n.procs = append(n.procs, p)
	}
	g := map[string]string{"branch": "├─", "right": "└─", "vertical": "│ ", "space": "  ", "ellipsis": "…", "arrow": "→"}
	if o.ASCII {
		g = map[string]string{"branch": "|-", "right": "`-", "vertical": "| ", "space": "  ", "ellipsis": "...", "arrow": "->"}
	}
	if o.Style == "" {
		fmt.Fprintln(w, "CGroup /:")
	} else {
		fmt.Fprintln(w, "Control group /:")
	}
	fmt.Fprintln(w, "-.slice")
	var walk func(n *cgNode, cgPath, prefix string)
	walk = func(n *cgNode, cgPath, prefix string) {
		sort.Slice(n.procs, func(i, j int) bool { return n.procs[i].PID < n.procs[j].PID })
		kids := make([]*cgNode, 0, len(n.children))
		for _, c := range n.children {
			kids = append(kids, c)
		}
		sort.Slice(kids, func(i, j int) bool {
			hi, hj := kernfsHash(kids[i].name), kernfsHash(kids[j].name)
			if hi != hj {
				return hi < hj
			}
			return kids[i].name < kids[j].name
		})
		width := 0
		for _, p := range n.procs {
			width = max(width, len(strconv.Itoa(p.PID)))
		}
		for i, p := range n.procs {
			glyph := g["branch"]
			if i == len(n.procs)-1 && len(kids) == 0 {
				glyph = g["right"]
			}
			room := -1 // -l: no limit
			if !o.Full {
				// What is left of the line after the prefix, the glyph, the
				// PID and a space.
				room = o.Columns - utf8.RuneCountInString(prefix) - width - 3
				if room <= 0 {
					room = 20
				}
			}
			cmd := cglsCommand(p, room, o.ASCII)
			if o.Style == "239" {
				cmd = cglsCommand239(p.Command, room)
			}
			fmt.Fprintf(w, "%s%s%*d %s\n", prefix, glyph, width, p.PID, cmd)
		}
		for i, c := range kids {
			glyph, next := g["branch"], g["vertical"]
			if i == len(kids)-1 {
				glyph, next = g["right"], g["space"]
			}
			p := path.Join(cgPath, c.name)
			ci := info[p]
			mark := ""
			switch {
			case o.Style == "239":
			case o.Style == "249": // a space after the name, then the mark
				mark = " "
				if ci.Delegate {
					mark += g["ellipsis"]
				}
			case ci.Delegate:
				mark = " " + g["ellipsis"]
			}
			if o.Style == "252" && ci.ID != 0 {
				mark += fmt.Sprintf(" (#%d)", ci.ID)
			}
			fmt.Fprintf(w, "%s%s%s%s\n", prefix, glyph, c.name, mark)
			if o.Style == "252" {
				for _, l := range strings.Split(strings.TrimSuffix(ci.Xattrs, "\n"), "\n") {
					if name, val, ok := strings.Cut(l, "="); ok {
						fmt.Fprintf(w, "%s%s%s %s: %s\n", prefix, next, g["arrow"], procfs.UnescapeOctal(name), procfs.UnescapeOctal(val))
					}
				}
			}
			walk(c, p, prefix+next)
		}
	}
	walk(root, "/", "")
}

// inCgroupProcs reports whether a process is in its cgroup's cgroup.procs,
// which systemd-cgls lists. A zombie leaves it when its last thread exits,
// although /proc/<pid>/cgroup still names the cgroup; a zombie leader whose
// other threads still run stays (systemd-cgls prints it as [comm]). ps, top
// and pstree show every zombie.
func inCgroupProcs(state string, threads int64) bool {
	return state != "Z" || threads > 1
}
