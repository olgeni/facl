package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("# facl defaults\nmouse = on   # trailing comment\n-scope=propagate\nbogus = 1\nno equals here\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FACL_CONFIG", path)

	fl := flag.NewFlagSet("facl", flag.ContinueOnError)
	mouse := fl.Bool("mouse", false, "")
	scope := fl.String("scope", "this", "")
	warn := applyConfig(fl)
	if len(warn) != 2 || !strings.Contains(warn[0], "unknown option \"bogus\"") || !strings.Contains(warn[1], "expected") {
		t.Fatalf("warnings = %q", warn)
	}
	if !*mouse || *scope != "propagate" {
		t.Fatalf("mouse=%v scope=%q", *mouse, *scope)
	}
	// the command line still wins
	if err := fl.Parse([]string{"-mouse=false", "-scope", "this"}); err != nil {
		t.Fatal(err)
	}
	if *mouse || *scope != "this" {
		t.Fatalf("after flags: mouse=%v scope=%q", *mouse, *scope)
	}

	// a missing file is silently fine; a bad value is a warning, not fatal
	t.Setenv("FACL_CONFIG", filepath.Join(dir, "nope"))
	if w := applyConfig(fl); len(w) != 0 {
		t.Fatalf("missing file: %q", w)
	}
	if err := os.WriteFile(path, []byte("mouse = maybe\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FACL_CONFIG", path)
	if w := applyConfig(fl); len(w) != 1 || !strings.Contains(w[0], "mouse") {
		t.Fatalf("bad bool: %q", w)
	}

	// XDG default location
	t.Setenv("FACL_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", dir)
	if got, want := configPath(), filepath.Join(dir, "facl", "config"); got != want {
		t.Fatalf("configPath = %q, want %q", got, want)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	if !strings.HasSuffix(configPath(), filepath.Join(".config", "facl", "config")) {
		t.Fatalf("configPath = %q", configPath())
	}
}
