package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"clifr/internal/live"
	"clifr/internal/recorder"
)

// liveSocketPath turns --live-socket into a path, "" for none. auto is the
// service's runtime directory (systemd's RuntimeDirectory=): a clifrd run by
// hand, as tests and benchmarks do, never takes the service's socket.
func liveSocketPath(v string) (string, error) {
	switch v {
	case "auto":
		dir, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":")
		if dir == "" {
			return "", nil
		}
		return filepath.Join(dir, live.SocketName), nil
	case "off", "":
		return "", nil
	}
	if !filepath.IsAbs(v) {
		return "", fmt.Errorf("--live-socket %q: want auto, off or an absolute path", v)
	}
	return v, nil
}

// startLive opens the socket clifr --now and events --follow ask on. Without it (an error is
// logged) clifrd records as always.
func startLive(path, dataDir, version string, r *recorder.Recorder, log *recorder.Logger) *http.Server {
	ln, err := live.Listen(path)
	if err != nil {
		log.Errorf("live socket: %v; recording without it (clifr --now and events --follow will not work)", err)
		return nil
	}
	srv := (&live.Server{Version: version, DataDir: dataDir, Now: r.Now, Hub: r.Hub(), Logf: log.Printf}).HTTPServer()
	go srv.Serve(ln)
	log.Printf("live socket at %s (clifr --now, clifr events --follow)", path)
	return srv
}
