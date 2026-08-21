package acl

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// otherGID returns a group the current user belongs to other than its
// primary one (so that chgrp is allowed without privileges), or -1.
func otherGID(t *testing.T, primary int) int {
	me, err := user.Current()
	if err != nil {
		return -1
	}
	gids, _ := me.GroupIds()
	for _, g := range gids {
		if n, err := strconv.Atoi(g); err == nil && n != primary {
			return n
		}
	}
	return -1
}

func statIDs(t *testing.T, p string) (int, int) {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	return int(sys.Uid), int(sys.Gid)
}

func TestBuildChownAndExecute(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	f := filepath.Join(sub, "f")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, nil, 0644); err != nil {
		t.Fatal(err)
	}
	os.Symlink("f", filepath.Join(sub, "lnk"))
	uid, gid := statIDs(t, dir)
	root := &FileInfo{Path: dir, IsDir: true, UID: uid, GID: gid}

	// nothing to change
	if steps, _, _ := BuildChown(root, -1, -1, true); len(steps) != 0 {
		t.Fatalf("no-op chown produced %v", steps)
	}
	if steps, _, _ := BuildChown(root, uid, gid, true); len(steps) != 0 {
		t.Fatalf("same owner produced %v", steps)
	}
	// non-recursive: only the root
	steps, _, _ := BuildChown(root, -1, 12345, false)
	if len(steps) != 1 || steps[0].Path != dir || steps[0].GID != 12345 || steps[0].UID != -1 {
		t.Fatalf("non-recursive: %+v", steps)
	}
	if got := steps[0].Args(); got[0] != "chown" || got[2] != ":12345" {
		t.Fatalf("Args = %v", got)
	}
	// recursive: root, sub, f; the symlink is skipped
	steps, skipped, errs := BuildChown(root, -1, 12345, true)
	if len(errs) != 0 || len(steps) != 3 || len(skipped) != 1 {
		t.Fatalf("recursive: steps=%d skipped=%v errs=%v", len(steps), skipped, errs)
	}
	for i, want := range []string{dir, sub, f} {
		if steps[i].Path != want {
			t.Fatalf("step %d = %s, want %s", i, steps[i].Path, want)
		}
	}

	// really change the group to another group of ours, through a Plan
	og := otherGID(t, gid)
	if og < 0 {
		t.Skip("current user has no second group to chgrp to")
	}
	p := &Plan{}
	p.AddChown(root, -1, og, true)
	if p.Empty() || len(p.Chowns) != 3 {
		t.Fatalf("plan: %+v", p.Chowns)
	}
	if errs := p.Execute(nil); len(errs) != 0 {
		t.Fatal(errs)
	}
	for _, path := range []string{dir, sub, f} {
		if _, g := statIDs(t, path); g != og {
			t.Errorf("%s: gid %d, want %d", path, g, og)
		}
	}
	// the symlink itself was not touched (lchown) — it still has the old gid
	if _, g := statIDs(t, filepath.Join(sub, "lnk")); g != gid {
		t.Errorf("symlink gid changed to %d", g)
	}
	// idempotent: nothing left to do
	root.GID = og
	if steps, _, _ := BuildChown(root, -1, og, true); len(steps) != 0 {
		t.Fatalf("second run: %+v", steps)
	}
}

func TestLookupIDs(t *testing.T) {
	if id, err := LookupUID("root"); err != nil || id != 0 {
		t.Fatalf("LookupUID(root) = %d, %v", id, err)
	}
	if id, err := LookupUID("0"); err != nil || id != 0 {
		t.Fatalf("LookupUID(0) = %d, %v", id, err)
	}
	if id, err := LookupGID("wheel"); err != nil || id != 0 {
		t.Fatalf("LookupGID(wheel) = %d, %v", id, err)
	}
	if _, err := LookupUID("no-such-user-xyz"); err == nil {
		t.Fatal("unknown user accepted")
	}
}
