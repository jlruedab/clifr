package main

import (
	"flag"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"

	"clifr/internal/pqstore"
)

// unprotectCmd is `clifrd unprotect`: the undo of --protect-files, for
// someone who wants to delete or move the recording's files by hand.
func unprotectCmd(args []string) error {
	fset := flag.NewFlagSet("clifrd unprotect", flag.ExitOnError)
	fset.Usage = func() {
		fmt.Fprint(fset.Output(), "clifrd unprotect makes a recording's files deletable again: clifrd makes them immutable when it\n"+
			"writes them, so an accidental rm -rf leaves them (protect_files in clifrd.yml, on by default).\n"+
			"Use it before deleting or moving them by hand, or before installing a clifrd older than 0.5.0,\n"+
			"which cannot delete protected files. Nothing is deleted. Stop clifrd first (or turn\n"+
			"protect_files off and restart it), or it protects what it writes next. Removing the clifrd\n"+
			"package does this by itself. For one file: chattr -i FILE.\n\n"+
			"Usage:\n  clifrd unprotect [--data-dir DIR]\n\nOptions:\n")
		fset.PrintDefaults()
	}
	dataDir, on := protectConfig(defaultConfig)
	if d := os.Getenv("CLIFR_DATA_DIR"); d != "" {
		dataDir = d
	}
	fset.StringVar(&dataDir, "data-dir", dataDir, "Parquet data directory (default: data_dir in "+defaultConfig+")")
	fset.StringVar(&dataDir, "D", dataDir, "short for --data-dir")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() > 0 {
		return fmt.Errorf("unprotect: unexpected argument %q", fset.Arg(0))
	}
	if st, err := os.Stat(dataDir); err != nil || !st.IsDir() {
		return fmt.Errorf("unprotect: no data directory %s", dataDir)
	}
	n, files, err := pqstore.Unprotect(dataDir)
	fmt.Printf("%s: %d of %d files were protected and no longer are\n", dataDir, n, files)
	if err != nil {
		return fmt.Errorf("unprotect: %w (run it as root)", err)
	}
	if on {
		fmt.Fprintln(os.Stderr, "clifrd: protect_files is on: a running clifrd protects the files it writes next, and all of them at its next start")
	}
	return nil
}

// protectConfig reads data_dir and protect_files from the configuration
// file; the defaults when it is missing or not valid (clifrd itself says so).
func protectConfig(path string) (dataDir string, on bool) {
	c := struct {
		DataDir string `yaml:"data_dir"`
		Protect bool   `yaml:"protect_files"`
	}{Protect: true}
	b, err := os.ReadFile(path)
	if err != nil || yaml.Unmarshal(b, &c) != nil {
		return defaultDataDir, true
	}
	if c.DataDir == "" {
		c.DataDir = defaultDataDir
	}
	return c.DataDir, c.Protect
}
