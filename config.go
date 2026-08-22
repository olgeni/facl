package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/olgeni/facl/acl"
)

// configKeys are the options a config file may set defaults for. Everything
// that would turn an interactive invocation into a non-interactive one (or
// skip a confirmation) is deliberately left out. "fs" is special: it takes
// an optional path prefix ("fs /mnt/nfs = zfs:passthrough,groupmask") and
// is resolved against the first path, see fsRule.
var configKeys = map[string]bool{"mouse": true, "scope": true, "fs": true}

// fsRule is an "fs [PREFIX] = SEMANTICS" line: the semantics to assume for
// paths under Prefix ("" = everywhere). The longest matching prefix wins;
// -fs on the command line beats them all.
type fsRule struct {
	Prefix string
	Props  acl.FSProps
	Spec   string
}

// fsRuleFor returns the -fs override the rules give for path (nil if none):
// the rule with the longest prefix that is path itself or one of its
// ancestors (paths are made absolute and cleaned first).
func fsRuleFor(rules []fsRule, path string) *acl.FSProps {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	var best *fsRule
	for i := range rules {
		r := &rules[i]
		p := r.Prefix
		if p != "" {
			if a, err := filepath.Abs(p); err == nil {
				p = a
			}
			if abs != p && !strings.HasPrefix(abs, strings.TrimSuffix(p, "/")+"/") {
				continue
			}
		}
		if best == nil || len(p) > len(best.Prefix) {
			best = r
		}
	}
	if best == nil {
		return nil
	}
	props := best.Props
	return &props
}

// configPath returns the config file to read: $FACL_CONFIG, else
// $XDG_CONFIG_HOME/facl/config, else ~/.config/facl/config.
func configPath() string {
	if p := os.Getenv("FACL_CONFIG"); p != "" {
		return p
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "facl", "config")
}

// parseConfig reads "key = value" lines ('#' starts a comment). It returns
// the settings in file order and one warning per line it could not use.
func parseConfig(path string) (settings [][2]string, warnings []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key, val = strings.TrimSpace(strings.TrimPrefix(key, "-")), strings.TrimSpace(val)
		if !ok || key == "" {
			warnings = append(warnings, fmt.Sprintf("%s:%d: expected \"option = value\"", path, n))
			continue
		}
		if k, prefix, hasPrefix := strings.Cut(key, " "); k == "fs" && hasPrefix {
			// fs PREFIX = SEMANTICS
			key, val = "fs", strings.TrimSpace(prefix)+"\x00"+val
		}
		if !configKeys[key] {
			warnings = append(warnings, fmt.Sprintf("%s:%d: unknown option %q (allowed: mouse, scope, fs [PATH])", path, n, key))
			continue
		}
		settings = append(settings, [2]string{key, val})
	}
	return settings, warnings, sc.Err()
}

// applyConfig sets the defaults from the config file on fl, before the
// command line is parsed (so flags still win), and returns the "fs" rules
// (resolved per path later, see fsRuleFor). A missing file is not an error;
// anything else is reported as a warning, never fatal.
func applyConfig(fl *flag.FlagSet) (rules []fsRule, warnings []string) {
	path := configPath()
	if path == "" {
		return nil, nil
	}
	settings, warnings, err := parseConfig(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, append(warnings, fmt.Sprintf("config %s: %v", path, err))
	}
	for _, kv := range settings {
		key, val := kv[0], kv[1]
		if key == "fs" {
			prefix, spec, _ := strings.Cut(val, "\x00")
			if spec == "" && prefix != "" && !strings.Contains(val, "\x00") {
				prefix, spec = "", prefix // "fs = SEMANTICS"
			}
			p, err := acl.ParseFSProps(spec)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("config %s: fs %s = %q: %v", path, prefix, spec, err))
				continue
			}
			rules = append(rules, fsRule{Prefix: prefix, Props: p, Spec: spec})
			continue
		}
		if f := fl.Lookup(key); f != nil {
			if _, isBool := f.Value.(interface{ IsBoolFlag() bool }); isBool {
				val = normalizeBool(val)
			}
		}
		if err := fl.Set(key, val); err != nil {
			warnings = append(warnings, fmt.Sprintf("config %s: %s = %q: %v", path, key, val, err))
		}
	}
	return rules, warnings
}

// normalizeBool maps on/off/yes/no (any case) onto what strconv.ParseBool
// understands; other values pass through.
func normalizeBool(v string) string {
	switch strings.ToLower(v) {
	case "on", "yes", "y", "true", "1", "t":
		return "true"
	case "off", "no", "n", "false", "0", "f":
		return "false"
	}
	return v
}
