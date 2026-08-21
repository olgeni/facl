package acl

import (
	"os"
	"testing"
)

func TestForFile(t *testing.T) {
	a := mustACL(t, "user:root:rwx:fdi:allow,group:wheel:r:fd:allow,everyone@:w:fn:deny,owner@:rwxpaARWcCos::allow")
	got := ForFile(a, 0644)
	want := mustACL(t, "group:wheel:r::allow,everyone@:w::deny,owner@:rwxpaARWcCos::allow")
	if !got.Equal(want) {
		t.Fatalf("ForFile:\n got  %s\n want %s", got, want)
	}
	if err := got.Validate(false); err != nil {
		t.Fatal(err)
	}
	// inherited flag is kept (it is not an inheritance flag)
	if got := ForFile(mustACL(t, "user:root:r:fdI:allow"), 0644); !got.Equal(mustACL(t, "user:root:r:I:allow")) {
		t.Fatalf("I flag: %s", got)
	}
	// nothing effective left: trivial ACL for the mode
	if got := ForFile(mustACL(t, "user:root:r:fi:allow"), 0640); !got.Equal(TrivialFromMode(0640)) {
		t.Fatalf("empty → trivial: %s", got)
	}
}

func TestBuildPlanMultiFiles(t *testing.T) {
	triv := TrivialFromMode(0644)
	d := &FileInfo{Path: "/x", Mode: 0755 | os.ModeDir, IsDir: true, ACL: TrivialFromMode(0755)}
	f1 := &FileInfo{Path: "/x/a", Mode: 0644, ACL: triv}
	f2 := &FileInfo{Path: "/x/b", Mode: 0600, ACL: TrivialFromMode(0600)}
	f3 := &FileInfo{Path: "/x/a/", Mode: 0644, ACL: triv} // same path, different spelling
	newACL := mustACL(t, "user:root:rwx:fd:allow,group:wheel:r:fi:allow,"+triv.String())
	// "this folder only": no file system access needed even for the dir
	p, err := BuildPlanMulti([]*FileInfo{f1, d, f2, f3}, newACL, ScopeThisOnly, ZFSDefaults)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 3 {
		t.Fatalf("steps = %d, want 3 (duplicate path collapsed): %+v", len(p.Steps), p.Steps)
	}
	if p.Steps[0].Path != "/x/a" || p.Steps[1].Path != "/x" || p.Steps[2].Path != "/x/b" {
		t.Fatalf("step order: %s, %s, %s", p.Steps[0].Path, p.Steps[1].Path, p.Steps[2].Path)
	}
	// the dir gets the ACL as is, files get it adapted (no inheritance flags)
	if !p.Steps[1].New.Equal(newACL) {
		t.Fatalf("dir New = %s", p.Steps[1].New)
	}
	for _, s := range []Step{p.Steps[0], p.Steps[2]} {
		if !s.New.Equal(ForFile(newACL, 0)) || s.New.Validate(false) != nil {
			t.Fatalf("%s: New = %s", s.Path, s.New)
		}
	}
	// an ACL with inheritance flags is only valid if some target is a dir
	if _, err := BuildPlanMulti([]*FileInfo{f1}, mustACL(t, "user:root:r:i:allow"), ScopeThisOnly, ZFSDefaults); err == nil {
		t.Fatal("invalid ACL accepted")
	}
	if _, err := BuildPlanMulti(nil, newACL, ScopeThisOnly, ZFSDefaults); err == nil {
		t.Fatal("no targets accepted")
	}
}
