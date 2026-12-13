// drift lists the tool versions distributions ship that clifr has not been
// checked against: the first step of finding a new procps, util-linux or
// sysstat whose output clifr no longer prints the same.
//
//	go run ./bench/drift [-checked FILE] [-dir DIR] [-all]
//
// checked.tsv says which package versions clifr's output was compared with,
// and where. The versions shipped come from Repology's API
// (https://repology.org/api/v1), one request per project and at most one a
// second. Repology knows versions, not output: what is listed here is
// unchecked, not wrong, and has to be compared with the real tool
// (clifr verify, the bench/*check.sh scripts). A mismatch in a version
// already in checked.tsv is not found here either.
//
// Exit status: 0 nothing unchecked, 1 something is, 2 a lookup failed or an
// error (what could not be looked up is listed as UNKNOWN, never as
// unchanged).
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed checked.tsv
var builtinChecked string

// watched are the releases always looked at, besides those in checked.tsv:
// the newest enterprise release, Debian, and the distributions that get new
// versions first. Repology has no AlmaLinux, Rocky Linux or RHEL 10:
// CentOS Stream 10 stands for them, somewhat ahead (checked.tsv has
// AlmaLinux 10.3's versions there).
var watched = []string{"centos_stream_10", "epel_10", "debian_13", "fedora_44", "fedora_rawhide", "debian_unstable"}

// notTheTool are source packages Repology files under a tool's project that
// do not contain the tool.
var notTheTool = []string{"systemd-extras", "systemd-udeb", "rust-uucore"}

// pkg is one package of a project as Repology's API returns it.
type pkg struct {
	Repo        string `json:"repo"`
	SubRepo     string `json:"subrepo"`
	SrcName     string `json:"srcname"`
	Version     string `json:"version"`
	OrigVersion string `json:"origversion"`
}

// check is a line of checked.tsv. version "-": deliberately not looked at;
// repo "*": every release without a line of its own.
type check struct {
	project, repo, version, where string
}

func parseChecked(text string) ([]check, error) {
	var out []check
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] == "" || f[1] == "" || f[2] == "" {
			return nil, fmt.Errorf("line %d: want PROJECT, REPO, VERSION and WHERE separated by tabs", i+1)
		}
		if f[1] == "*" && f[2] != "-" {
			return nil, fmt.Errorf("line %d: repo * needs the version -", i+1)
		}
		if key := f[0] + " " + f[1]; seen[key] {
			return nil, fmt.Errorf("line %d: %s is there twice", i+1, key)
		} else {
			seen[key] = true
		}
		out = append(out, check{f[0], f[1], f[2], f[3]})
	}
	if len(out) == 0 {
		return nil, errors.New("no versions in it")
	}
	return out, nil
}

// upstream is a package version without its epoch and package revision
// ("2:4.0.4-9ubuntu1" -> "4.0.4").
func upstream(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 {
		v = v[:i]
	}
	return v
}

var releaseRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*`)

// release is the upstream version's number, the same in every distribution
// ("4.99.4+dfsg" -> "4.99.4"; a pre-release "263~rc3" keeps its suffix).
func release(v string) string {
	u := upstream(v)
	n := releaseRE.FindString(u)
	if n == "" || strings.HasPrefix(u[len(n):], "~") {
		return u
	}
	return n
}

// compare orders package versions as dpkg does (rpm agrees on the versions
// met here): epoch, then runs of other characters and of digits in turn,
// "~" before everything, the end of the string included.
func compare(a, b string) int {
	ea, ra := epoch(a)
	eb, rb := epoch(b)
	if c := compareRuns(ea, eb); c != 0 {
		return c
	}
	return compareRuns(ra, rb)
}

func epoch(v string) (string, string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		return e, rest
	}
	return "0", v
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func compareRuns(a, b string) int {
	weight := func(s string) int {
		switch {
		case s == "" || digit(s[0]):
			return 0
		case s[0] == '~':
			return -1
		case s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z':
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	for a != "" || b != "" {
		for a != "" && !digit(a[0]) || b != "" && !digit(b[0]) {
			wa, wb := weight(a), weight(b)
			if wa != wb {
				return sign(wa - wb)
			}
			a, b = a[1:], b[1:] // equal weights: both start with the same character
		}
		na, nb := digits(a), digits(b)
		a, b = a[len(na):], b[len(nb):]
		na, nb = strings.TrimLeft(na, "0"), strings.TrimLeft(nb, "0")
		if len(na) != len(nb) {
			return sign(len(na) - len(nb))
		}
		if c := strings.Compare(na, nb); c != 0 {
			return c
		}
	}
	return 0
}

func digits(s string) string {
	i := 0
	for i < len(s) && digit(s[i]) {
		i++
	}
	return s[:i]
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// newest is the newest version a release ships of a project (Repology lists
// the release's own and its updates', and every build of the enterprise
// ones), "" for none. Backports and proposed updates are not what an
// installed host has.
func newest(pkgs []pkg, repo string) string {
	var best string
	for _, p := range pkgs {
		if p.Repo != repo || slices.Contains(notTheTool, p.SrcName) ||
			strings.Contains(p.SubRepo, "backports") || strings.Contains(p.SubRepo, "proposed") {
			continue
		}
		v := p.OrigVersion
		if v == "" {
			v = p.Version
		}
		if best == "" || compare(v, best) > 0 {
			best = v
		}
	}
	return best
}

// What a finding says.
const (
	newVersion  = "NEW VERSION"  // a checked release now ships another upstream version
	unchecked   = "UNCHECKED"    // a version not checked on any release
	newRevision = "new revision" // the same upstream version, packaged again (patches may change the output)
	unknown     = "UNKNOWN"      // the lookup failed or the package is not listed
	same        = "checked"
)

type finding struct {
	kind, project, repo, version, note string
}

// judge compares what the releases ship of one project with the versions
// checked.
func judge(project string, checks []check, pkgs []pkg) []finding {
	var out []finding
	mine := map[string]check{}
	var done []check // with a version, for "the newest checked"
	for _, c := range checks {
		if c.project != project {
			continue
		}
		mine[c.repo] = c
		if c.version != "-" {
			done = append(done, c)
		}
	}
	var repos []string
	for _, c := range checks { // every checked release, also those this project has no line for
		if c.repo != "*" && !slices.Contains(repos, c.repo) {
			repos = append(repos, c.repo)
		}
	}
	for _, r := range watched {
		if !slices.Contains(repos, r) {
			repos = append(repos, r)
		}
	}
	for _, repo := range repos {
		c, ok := mine[repo]
		if !ok {
			c = mine["*"]
		}
		if c.version == "-" {
			continue
		}
		v := newest(pkgs, repo)
		if v == "" {
			if ok {
				out = append(out, finding{unknown, project, repo, "", "not listed by Repology; checked " + c.version})
			}
			continue // a release without the package
		}
		f := finding{same, project, repo, v, ""}
		switch {
		case ok && compare(v, c.version) <= 0:
		case ok && upstream(v) == upstream(c.version):
			f.kind, f.note = newRevision, "checked "+c.version
		case ok:
			f.kind, f.note = newVersion, "checked "+c.version
		default:
			i := slices.IndexFunc(done, func(d check) bool { return release(d.version) == release(v) })
			if i >= 0 {
				f.note = "on " + done[i].repo
				break
			}
			f.kind, f.note = unchecked, nearest(done, v)
		}
		out = append(out, f)
	}
	return out
}

// nearest names the checked versions on both sides of v.
func nearest(done []check, v string) string {
	var below, above string
	for _, d := range done {
		r := release(d.version)
		switch c := compareRuns(r, release(v)); {
		case c < 0 && (below == "" || compareRuns(r, below) > 0):
			below = r
		case c > 0 && (above == "" || compareRuns(r, above) < 0):
			above = r
		}
	}
	switch {
	case below != "" && above != "":
		return "checked " + below + " and " + above
	case below != "":
		return "newest checked " + below
	case above != "":
		return "oldest checked " + above
	}
	return "no version checked"
}

// source returns a project's packages.
type source func(project string) ([]pkg, error)

func decode(b []byte) ([]pkg, error) {
	var out []pkg
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 { // what the API answers for a name it does not know
		return nil, errors.New("no such project")
	}
	return out, nil
}

// fromDir reads saved API answers, DIR/PROJECT.json.
func fromDir(dir string) source {
	return func(project string) ([]pkg, error) {
		b, err := os.ReadFile(filepath.Join(dir, project+".json"))
		if err != nil {
			return nil, err
		}
		return decode(b)
	}
}

// fromAPI asks Repology: at most one request a second (its terms of use,
// retries included), three tries each (it does time out now and then).
func fromAPI(base, agent string, pause time.Duration) source {
	client := &http.Client{Timeout: 60 * time.Second}
	var last time.Time
	get := func(project string) ([]byte, error) {
		time.Sleep(time.Until(last.Add(pause)))
		defer func() { last = time.Now() }()
		req, err := http.NewRequest("GET", base+"/project/"+url.PathEscape(project), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", agent)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New(resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	}
	return func(project string) ([]pkg, error) {
		var err error
		for range 3 {
			var b []byte
			if b, err = get(project); err == nil {
				return decode(b)
			}
		}
		return nil, err
	}
}

// run prints the findings and returns the exit status.
func run(w io.Writer, checks []check, get source, all bool) int {
	var projects []string
	for _, c := range checks {
		if !slices.Contains(projects, c.project) {
			projects = append(projects, c.project)
		}
	}
	var found []finding
	for _, p := range projects {
		pkgs, err := get(p)
		if err != nil {
			found = append(found, finding{unknown, p, "(all)", "", "lookup failed: " + err.Error()})
			continue
		}
		found = append(found, judge(p, checks, pkgs)...)
	}
	count := map[string]int{}
	for _, kind := range []string{newVersion, unchecked, newRevision, unknown, same} {
		for _, f := range found {
			if f.kind != kind {
				continue
			}
			count[kind]++
			if kind != same || all {
				fmt.Fprintf(w, "%-12s  %-16s  %-16s  %-34s  %s\n", f.kind, f.project, f.repo, f.version, f.note)
			}
		}
	}
	fmt.Fprintf(w, "%d projects: %d new versions on checked releases, %d unchecked versions, %d new revisions, %d unknown, %d checked\n",
		len(projects), count[newVersion], count[unchecked], count[newRevision], count[unknown], count[same])
	switch {
	case count[unknown] > 0:
		return 2
	case count[newVersion]+count[unchecked]+count[newRevision] > 0:
		return 1
	}
	return 0
}

func main() {
	file := flag.String("checked", "", "the versions checked (default: bench/drift/checked.tsv as built in)")
	dir := flag.String("dir", "", "read saved API answers (DIR/PROJECT.json) instead of asking Repology")
	all := flag.Bool("all", false, "also list what is checked")
	agent := flag.String("user-agent", "tool-version-check/1.0", "the User-Agent sent to Repology")
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	text := builtinChecked
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			fmt.Fprintln(os.Stderr, "drift:", err)
			os.Exit(2)
		}
		text = string(b)
	}
	checks, err := parseChecked(text)
	if err != nil {
		fmt.Fprintln(os.Stderr, "drift: checked versions:", err)
		os.Exit(2)
	}
	get := fromAPI("https://repology.org/api/v1", *agent, 1100*time.Millisecond)
	if *dir != "" {
		get = fromDir(*dir)
	}
	os.Exit(run(os.Stdout, checks, get, *all))
}
