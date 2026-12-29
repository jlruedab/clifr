package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"time"

	"clifr/internal/live"
	"clifr/internal/query"
)

// nowNeeds is what a command needs from --now's sample besides processes:
// open files otherwise come from the last walk (2 minutes), UDP sockets and
// queues from the last dump of every socket (5 minutes), and a UDP socket's
// owner from the walk.
func nowNeeds(tool string, p parsed) live.Request {
	switch tool {
	case "lsof":
		return live.Request{Files: true, Sockets: true}
	case "ss":
		return live.Request{Files: p.has("processes"), Sockets: true}
	case "netstat":
		return live.Request{Files: p.has("programs"), Sockets: true}
	case "nethogs":
		return live.Request{Sockets: true}
	}
	return live.Request{}
}

// askNow has the clifrd running here take a sample and write it to disk
// (--now) and sets g.nowMS, the moment to show. When clifrd refuses, that is
// its last sample on disk, and a warning says so.
func askNow(g *globals, need live.Request) error {
	res, err := live.Now(liveSocket(), need)
	if err != nil {
		return fmt.Errorf("--now: %w", err)
	}
	if !sameDir(res.DataDir, g.dataDir) {
		return usageError{fmt.Errorf("--now: the clifrd running here records to %s, not %s (--data-dir)", res.DataDir, g.dataDir)}
	}
	g.nowMS = res.SampleMS
	if g.nowMS == 0 {
		return fmt.Errorf("--now: clifrd refused a sample (%s) and has written none since it started", res.Refused)
	}
	age := time.Since(time.UnixMilli(res.SampleMS)).Round(time.Second)
	switch {
	case res.Refused != "":
		g.nowNote = fmt.Sprintf("warning: not as of now: clifrd refused a sample (%s). This is its last one on disk, %s ago", res.Refused, age)
	case res.Shared && age >= time.Second:
		g.nowNote = fmt.Sprintf("the sample of %s ago: clifrd takes one every 10 s on request (fewer when they are slow)", age)
	}
	return nil
}

// liveSocket is the socket of the clifrd running here.
func liveSocket() string {
	return cmp.Or(os.Getenv("CLIFR_LIVE_SOCKET"), live.DefaultSocket)
}

func sameDir(a, b string) bool {
	sa, err := os.Stat(a)
	if err != nil {
		return false
	}
	sb, err := os.Stat(b)
	return err == nil && os.SameFile(sa, sb)
}

// checkNow refuses --now with what it cannot go with.
func checkNow(g *globals, sub string) error {
	if !g.now {
		return nil
	}
	switch {
	case sub != "":
		return usageError{fmt.Errorf("--now is for a recorded command (clifr --now \"ps aux\"), not for clifr %s", sub)}
	case len(g.ats) > 0 || g.until != "":
		return usageError{errors.New("--now is a time of its own: give it alone, or with --since for a range that ends now")}
	case g.host != "":
		return usageError{errors.New("--now asks the clifrd of this machine: run it on the host itself, or use --at with --host")}
	case g.fromBundle:
		return usageError{errors.New("--now asks the running clifrd: a bundle has no now (use --at)")}
	}
	return nil
}

// nowHeader prints the moment --now shows.
func nowHeader(g *globals, w query.Window) {
	zone := query.ZoneLabel(time.UnixMilli(g.nowMS))
	if w.IsRange() {
		query.Header("time: %s .. now, %s %s", query.FormatMS(w.From), query.FormatMS(w.To), zone)
	} else {
		query.Header("time: now, %s %s", query.FormatMS(w.At), zone)
	}
	if g.nowNote != "" {
		query.Header("%s", g.nowNote)
	}
}
