package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"3.3.17-14.el9", "3.3.17-15.el9", -1},
		{"239-82.el8", "239-82.el8_10.1", -1},
		{"239-82.el8_10.9", "239-82.el8_10.13", -1},
		{"2:4.0.4-9ubuntu1", "2:4.0.4-9ubuntu1", 0},
		{"2:3.3.17-6ubuntu2", "2:3.3.17-6ubuntu2.1", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"263~rc3-1", "263-1", -1},
		{"0.8.0-0ubuntu3", "0.10.0-1ubuntu2~26.04.1", -1},
		{"2.41.3-3ubuntu2.4", "2.41.3-3ubuntu2", 1},
		{"1.01", "1.1", 0},
	} {
		if got := compare(c.a, c.b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compare(c.b, c.a); got != -c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestRelease(t *testing.T) {
	for v, want := range map[string]string{
		"2:4.0.4-9ubuntu1":       "4.0.4",
		"4.99.4+dfsg-2build2":    "4.99.4",
		"0.35.0+ds-1ubuntu2":     "0.35.0",
		"31+20240202-2ubuntu7.2": "31",
		"263~rc3-1":              "263~rc3",
		"3.3.15-14.el8":          "3.3.15",
	} {
		if got := release(v); got != want {
			t.Errorf("release(%q) = %q, want %q", v, got, want)
		}
	}
}

// The list built in is well formed.
func TestCheckedList(t *testing.T) {
	if _, err := parseChecked(builtinChecked); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "procps\trocky_8\t1", "a\tb\t1\tx\na\tb\t2\tx", "a\t*\t1\tx"} {
		if _, err := parseChecked(bad); err == nil {
			t.Errorf("parseChecked(%q): no error", bad)
		}
	}
}

func TestJudge(t *testing.T) {
	checks, err := parseChecked("tool\trocky_8\t1.0-1.el8\tvm\n" +
		"tool\talmalinux_9\t1.2-1.el9\tvm\n" +
		"tool\tubuntu_22_04\t1.1-1\tvm\n" +
		"tool\tubuntu_24_04\t1.3-1\tvm\n" +
		"tool\tubuntu_26_04\t-\tnot the default\n" +
		"other\tepel_8\t1-1\tvm\n")
	if err != nil {
		t.Fatal(err)
	}
	row := func(repo, sub, src, v string) pkg {
		return pkg{Repo: repo, SubRepo: sub, SrcName: src, OrigVersion: v}
	}
	got := map[string]string{}
	for _, f := range judge("tool", checks, []pkg{
		row("rocky_8", "BaseOS", "tool", "1.0-2.el8"), row("rocky_8", "BaseOS", "tool", "1.0-1.el8"), // rebuilt
		row("almalinux_9", "BaseOS", "tool", "1.4-1.el9"), // new version
		// Not what the host has: the release is as checked.
		row("ubuntu_22_04", "jammy/main", "tool", "1.1-1"), row("ubuntu_22_04", "jammy-backports/main", "tool", "2.0-1"),
		// ubuntu_24_04 is missing
		row("ubuntu_26_04", "resolute/main", "tool", "9-1"), // "-"
		row("debian_13", "trixie/main", "tool", "1.2+dfsg-3"),
		row("debian_unstable", "sid/main", "tool", "1.2.1-3"),
		row("fedora_44", "release", "tool", "2.0-3.fc44"),
		row("epel_10", "", "systemd-extras", "7-1"), // another package
		row("freebsd", "", "tool", "8"),             // not followed
	}) {
		got[f.repo] = f.kind + "|" + f.version + "|" + f.note
	}
	want := map[string]string{
		"rocky_8":         "new revision|1.0-2.el8|checked 1.0-1.el8",
		"almalinux_9":     "NEW VERSION|1.4-1.el9|checked 1.2-1.el9",
		"ubuntu_22_04":    "checked|1.1-1|",
		"ubuntu_24_04":    "UNKNOWN||not listed by Repology; checked 1.3-1",
		"debian_13":       "checked|1.2+dfsg-3|on almalinux_9",
		"debian_unstable": "UNCHECKED|1.2.1-3|checked 1.2 and 1.3",
		"fedora_44":       "UNCHECKED|2.0-3.fc44|newest checked 1.3",
	}
	for repo, w := range want {
		if got[repo] != w {
			t.Errorf("%s: %q, want %q", repo, got[repo], w)
		}
		delete(got, repo)
	}
	for repo, g := range got {
		t.Errorf("unexpected: %s: %s", repo, g)
	}
}

// A failed lookup is reported and never passes for "nothing new".
func TestRunStatus(t *testing.T) {
	checks, _ := parseChecked("tool\trocky_8\t1.0-1.el8\tvm\n")
	ok := func(v string) source {
		return func(string) ([]pkg, error) { return []pkg{{Repo: "rocky_8", OrigVersion: v}}, nil }
	}
	for _, c := range []struct {
		get  source
		want int
		text string
	}{
		{ok("1.0-1.el8"), 0, "0 unknown, 1 checked"},
		{ok("1.1-1.el8"), 1, "NEW VERSION"},
		{func(string) ([]pkg, error) { return nil, errors.New("timeout") }, 2, "lookup failed: timeout"},
	} {
		var b strings.Builder
		if got := run(&b, checks, c.get, false); got != c.want || !strings.Contains(b.String(), c.text) {
			t.Errorf("status %d, want %d, with %q:\n%s", got, c.want, c.text, b.String())
		}
	}
}

func TestFromAPI(t *testing.T) {
	var asked int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		switch {
		case r.URL.Path == "/project/none":
			w.Write([]byte("[]"))
		case asked < 3:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		default:
			w.Write([]byte(`[{"repo":"rocky_8","origversion":"1-1","extra":1}]`))
		}
	}))
	defer srv.Close()
	get := fromAPI(srv.URL, "test", 0)
	if p, err := get("tool"); err != nil || len(p) != 1 || asked != 3 {
		t.Errorf("after two failures: %v, %v, %d requests", p, err, asked)
	}
	if _, err := get("none"); err == nil {
		t.Error("a project Repology does not know: no error")
	}
}
