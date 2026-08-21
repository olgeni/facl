package acl

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// ChownStep is an ownership change for one path (-1 = leave as is).
type ChownStep struct {
	Path           string
	UID, GID       int
	OldUID, OldGID int
}

// Args renders the step as a chown(8) command line.
func (c ChownStep) Args() []string {
	spec := ""
	if c.UID >= 0 {
		spec = strconv.Itoa(c.UID)
	}
	if c.GID >= 0 {
		spec += ":" + strconv.Itoa(c.GID)
	}
	return []string{"chown", "-h", spec, c.Path}
}

// String renders the step as a shell command.
func (c ChownStep) String() string {
	a := c.Args()
	parts := make([]string, len(a))
	for i, x := range a {
		parts[i] = ShellQuote(x)
	}
	return strings.Join(parts, " ")
}

// Changes reports whether the step changes anything.
func (c ChownStep) Changes() bool {
	return (c.UID >= 0 && c.UID != c.OldUID) || (c.GID >= 0 && c.GID != c.OldGID)
}

// BuildChown plans changing the owner and/or group of root (and, if
// recursive, of everything below it; symlinks are neither followed nor
// changed). uid/gid of -1 mean "keep". Paths whose ownership already
// matches are left out.
func BuildChown(root *FileInfo, uid, gid int, recursive bool) (steps []ChownStep, skipped []string, errs []error) {
	if uid < 0 && gid < 0 {
		return nil, nil, nil
	}
	add := func(path string, ouid, ogid int) {
		s := ChownStep{Path: path, UID: uid, GID: gid, OldUID: ouid, OldGID: ogid}
		if s.Changes() {
			steps = append(steps, s)
		}
	}
	add(root.Path, root.UID, root.GID)
	if !recursive || !root.IsDir {
		return
	}
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			errs = append(errs, err)
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, de := range entries {
			full := filepath.Join(dir, de.Name())
			if de.Type()&os.ModeSymlink != 0 {
				skipped = append(skipped, full)
				continue
			}
			st, err := os.Lstat(full)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			ouid, ogid := -1, -1
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				ouid, ogid = int(sys.Uid), int(sys.Gid)
			}
			add(full, ouid, ogid)
			if de.IsDir() {
				walk(full)
			}
		}
	}
	walk(root.Path)
	return
}

// ExecuteChown applies the steps with lchown(2).
func ExecuteChown(steps []ChownStep) []error {
	var errs []error
	for _, s := range steps {
		if err := os.Lchown(s.Path, s.UID, s.GID); err != nil {
			errs = append(errs, fmt.Errorf("chown %s: %w", s.Path, err))
		}
	}
	return errs
}

// LookupUID resolves a user name or numeric id.
func LookupUID(s string) (int, error) {
	e, err := ParsePrincipal("user:" + s)
	if err != nil {
		return -1, err
	}
	return e.ID, nil
}

// LookupGID resolves a group name or numeric id.
func LookupGID(s string) (int, error) {
	e, err := ParsePrincipal("group:" + s)
	if err != nil {
		return -1, err
	}
	return e.ID, nil
}
