package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultConfig = "/etc/clifr/clifrd.yml"

// scalar takes any YAML scalar as its text ("30s", 2G, 72h, 2%).
type scalar string

func (s *scalar) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: want a single value", n.Line)
	}
	*s = scalar(n.Value)
	return nil
}

// fileConfig is clifrd.yml. Each setting is the value of a flag; a flag
// given on the command line wins.
type fileConfig struct {
	DataDir   scalar `yaml:"data_dir"`
	Retention scalar `yaml:"retention"`
	MaxSize   scalar `yaml:"max_size"`
	LogLevel  scalar `yaml:"log_level"`
	Intervals struct {
		Process  scalar `yaml:"process"`
		System   scalar `yaml:"system"`
		Files    scalar `yaml:"files"`
		Keyframe scalar `yaml:"keyframe"`
		Flush    scalar `yaml:"flush"`
		Early    scalar `yaml:"early_flush"`
	} `yaml:"intervals"`
	Collectors struct {
		ProcessEvents scalar `yaml:"process_events"`
		TCP           scalar `yaml:"tcp"`
		Files         scalar `yaml:"files"`
		ProcessIO     scalar `yaml:"process_io"`
		TCPTraffic    scalar `yaml:"tcp_traffic"`
	} `yaml:"collectors"`
	ProtectFiles scalar `yaml:"protect_files"`
	CPUBudget    scalar `yaml:"cpu_budget"`
	GCHeapTarget scalar `yaml:"gc_heap_target"`
	MaxCmdline   scalar `yaml:"max_cmdline"`
	MaxFiles     scalar `yaml:"max_files_per_process"`
	MemoryGuard  scalar `yaml:"memory_guard"`
	EventBudget  struct {
		Processes    scalar `yaml:"processes"`
		ProcessesMax scalar `yaml:"processes_max"`
		CmdlineBytes scalar `yaml:"cmdline_bytes"`
		Connections  scalar `yaml:"connections"`
		Retransmits  scalar `yaml:"retransmits"`
	} `yaml:"event_budget"`
	LiveSocket  scalar   `yaml:"live_socket"`
	Metrics     scalar   `yaml:"metrics"`
	MetricsTLS  scalar   `yaml:"metrics_tls_config"`
	Serve       scalar   `yaml:"serve"`
	ServeTokens scalar   `yaml:"serve_tokens"`
	ServeTLSDir scalar   `yaml:"serve_tls_dir"`
	ServeTLS    scalar   `yaml:"serve_tls_config"`
	Redact      []string `yaml:"redact"`
	VerifyEvery scalar   `yaml:"verify_every"`
}

// notYet names settings of the clifrd.yml spec that this release rejects.
var notYet = map[string]string{
	"memory_limit": "use gc_heap_target: a hard memory limit makes the garbage collector run continuously (CPU); the systemd unit's MemoryMax is the hard limit",
	"encryption":   "clifrd does not encrypt its data (protect the data directory and bundles by file permissions)",
}

// applyConfig reads the configuration file and sets every flag it gives
// that was not given on the command line. A missing file is an error only
// when it was named with -C/--config.
func applyConfig(fset *flag.FlagSet, path string, named bool) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !named {
		return nil
	}
	if err != nil {
		return err
	}
	var top map[string]any
	if err := yaml.Unmarshal(b, &top); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for k := range top {
		if why, ok := notYet[k]; ok {
			return fmt.Errorf("%s: %s: %s", path, k, why)
		}
	}
	var c fileConfig
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) { // io.EOF: an empty file
		return fmt.Errorf("%s: %w", path, err)
	}
	given := map[string]bool{}
	fset.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, s := range []struct {
		flag string
		v    scalar
	}{
		{"data-dir", c.DataDir}, {"retention", c.Retention}, {"max-size", c.MaxSize}, {"log-level", c.LogLevel}, {"protect-files", c.ProtectFiles},
		{"interval", c.Intervals.Process}, {"sys-interval", c.Intervals.System}, {"fd-interval", c.Intervals.Files},
		{"keyframe-interval", c.Intervals.Keyframe}, {"flush-interval", c.Intervals.Flush}, {"early-flush", c.Intervals.Early},
		{"events", c.Collectors.ProcessEvents}, {"tcp", c.Collectors.TCP}, {"fd-mode", c.Collectors.Files}, {"proc-io", c.Collectors.ProcessIO}, {"tcp-traffic", c.Collectors.TCPTraffic},
		{"cpu-budget", c.CPUBudget}, {"gc-heap-target", c.GCHeapTarget}, {"max-cmdline", c.MaxCmdline}, {"max-files-per-process", c.MaxFiles}, {"memory-guard", c.MemoryGuard},
		{"event-budget-processes", c.EventBudget.Processes}, {"event-budget-processes-max", c.EventBudget.ProcessesMax},
		{"event-budget-cmdline", c.EventBudget.CmdlineBytes}, {"event-budget-connections", c.EventBudget.Connections},
		{"event-budget-retransmits", c.EventBudget.Retransmits},
		{"live-socket", c.LiveSocket}, {"metrics", c.Metrics}, {"metrics-tls-config", c.MetricsTLS}, {"serve", c.Serve}, {"serve-tokens", c.ServeTokens}, {"serve-tls-dir", c.ServeTLSDir}, {"serve-tls-config", c.ServeTLS},
		{"verify-every", c.VerifyEvery},
	} {
		if s.v == "" || given[s.flag] || given[short[s.flag]] {
			continue
		}
		if err := fset.Set(s.flag, string(s.v)); err != nil {
			return fmt.Errorf("%s: %s: %w", path, yamlName(s.flag), err)
		}
	}
	if !given["redact"] {
		for _, p := range c.Redact {
			if err := fset.Set("redact", p); err != nil {
				return fmt.Errorf("%s: redact: %w", path, err)
			}
		}
	}
	return nil
}

// short maps a flag to its one-letter alias.
var short = map[string]string{"data-dir": "D", "config": "C"}

func yamlName(flagName string) string {
	for y, f := range map[string]string{"intervals.process": "interval", "intervals.system": "sys-interval", "intervals.files": "fd-interval",
		"intervals.keyframe": "keyframe-interval", "intervals.flush": "flush-interval", "intervals.early_flush": "early-flush",
		"collectors.process_events": "events", "collectors.tcp": "tcp", "collectors.files": "fd-mode",
		"collectors.process_io": "proc-io", "collectors.tcp_traffic": "tcp-traffic", "event_budget.processes": "event-budget-processes",
		"event_budget.processes_max": "event-budget-processes-max", "event_budget.cmdline_bytes": "event-budget-cmdline",
		"event_budget.connections": "event-budget-connections",
		"event_budget.retransmits": "event-budget-retransmits"} {
		if f == flagName {
			return y
		}
	}
	return strings.ReplaceAll(flagName, "-", "_")
}
