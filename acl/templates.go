package acl

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// YankName is the template name used by yank/paste.
const YankName = "yank"

var templateName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// StateDir returns the directory where facl keeps the yank register and
// named templates: $XDG_STATE_HOME/facl, or ~/.local/state/facl. It is not
// created here; Save* create it with mode 0700.
func StateDir() (string, error) {
	if d := os.Getenv("FACL_STATE_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "facl"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("cannot determine the home directory for the facl state dir (set XDG_STATE_HOME or FACL_STATE_DIR)")
	}
	return filepath.Join(home, ".local", "state", "facl"), nil
}

// TemplatePath returns the file for a template name (NAME.acl in StateDir).
func TemplatePath(name string) (string, error) {
	if !templateName.MatchString(name) {
		return "", fmt.Errorf("invalid template name %q (use letters, digits, . _ -)", name)
	}
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name+".acl"), nil
}

// Template is a saved ACL with its provenance.
type Template struct {
	Name    string
	From    string // path it was taken from
	Kind    string // "directory" or "file"
	Saved   time.Time
	Entries ACL
	Path    string // file on disk
}

// SaveTemplate stores a as template name, recording where it came from. The
// file is in getfacl(1)/setfacl -M format (comment header, one entry per
// line) and is created mode 0600 in a 0700 directory.
func SaveTemplate(name string, a ACL, from *FileInfo) (string, error) {
	path, err := TemplatePath(name)
	if err != nil {
		return "", err
	}
	if len(a) == 0 {
		return "", fmt.Errorf("refusing to save an empty ACL")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# facl template: %s\n", name)
	if from != nil {
		kind := "file"
		if from.IsDir {
			kind = "directory"
		}
		fmt.Fprintf(&b, "# from: %s (%s, %04o, owner %s, group %s)\n", from.Path, kind, from.Mode.Perm(), from.Owner, from.Group)
	}
	fmt.Fprintf(&b, "# saved: %s\n", time.Now().Format(time.RFC3339))
	b.WriteString("# apply from a shell with: setfacl -b -M " + path + " PATH...\n")
	for _, e := range a {
		b.WriteString(e.String() + "\n")
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// LoadTemplate reads a template by name.
func LoadTemplate(name string) (*Template, error) {
	path, err := TemplatePath(name)
	if err != nil {
		return nil, err
	}
	return readTemplate(name, path)
}

func readTemplate(name, path string) (*Template, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no template %q (%s)", name, path)
		}
		return nil, err
	}
	defer f.Close()
	return parseTemplate(name, path, f)
}

// LoadACLFile reads an ACL from a file in template / getfacl(1) format
// (comment lines ignored, one entry per line or comma-separated).
func LoadACLFile(path string) (ACL, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	t, err := parseTemplate(path, path, f)
	if err != nil {
		return nil, err
	}
	return t.Entries, nil
}

// ParseACLText reads an ACL in template / getfacl(1) format from r (name is
// used in errors).
func ParseACLText(name string, r io.Reader) (ACL, error) {
	t, err := parseTemplate(name, name, r)
	if err != nil {
		return nil, err
	}
	return t.Entries, nil
}

func parseTemplate(name, path string, r io.Reader) (*Template, error) {
	t := &Template{Name: name, Path: path}
	var body strings.Builder
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "# from: "):
			rest := strings.TrimPrefix(line, "# from: ")
			if i := strings.LastIndex(rest, " ("); i > 0 {
				t.From = rest[:i]
				if strings.HasPrefix(rest[i+2:], "directory") {
					t.Kind = "directory"
				} else {
					t.Kind = "file"
				}
			} else {
				t.From = rest
			}
		case strings.HasPrefix(line, "# saved: "):
			t.Saved, _ = time.Parse(time.RFC3339, strings.TrimPrefix(line, "# saved: "))
		case strings.HasPrefix(line, "#"), line == "":
		default:
			body.WriteString(line + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	a, err := ParseACL(body.String())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(a) == 0 {
		return nil, fmt.Errorf("%s: no entries", path)
	}
	t.Entries = a
	return t, nil
}

// ListTemplates returns all saved templates (including the yank register),
// sorted by name.
func ListTemplates() ([]*Template, error) {
	dir, err := StateDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Template
	for _, de := range entries {
		name := strings.TrimSuffix(de.Name(), ".acl")
		if de.IsDir() || name == de.Name() || !templateName.MatchString(name) {
			continue
		}
		t, err := readTemplate(name, filepath.Join(dir, de.Name()))
		if err != nil {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// DeleteTemplate removes a template.
func DeleteTemplate(name string) error {
	path, err := TemplatePath(name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}
