package acl

import (
	"os"
	"testing"
)

func TestIsTrivial(t *testing.T) {
	for _, m := range []os.FileMode{0644, 0755, 0046, 0457, 0000, 0777} {
		if !IsTrivial(TrivialFromMode(m)) {
			t.Errorf("trivial ACL for %04o reported non-trivial", m)
		}
	}
	for _, s := range []string{
		"user:root:r::allow," + TrivialFromMode(0644).String(),
		"owner@:r:f:allow",
		"owner@:c::deny",
		"owner@:d::allow",
		"group@:C::allow",
		"everyone@:A::allow",
	} {
		if IsTrivial(mustACL(t, s)) {
			t.Errorf("%s reported trivial", s)
		}
	}
	// owner@ may have the write_* bits; group@/everyone@ may deny them
	if !IsTrivial(mustACL(t, "owner@:rwxpaARWcCos::allow,group@:w::deny,everyone@:CoAW::deny")) {
		t.Error("owner write bits / deny of write bits should be trivial")
	}
}

func TestModeFromACL(t *testing.T) {
	cases := []struct {
		acl  string
		want os.FileMode
	}{
		{TrivialFromMode(0644).String(), 0644},
		{TrivialFromMode(0046).String(), 0046},
		{TrivialFromMode(0750).String(), 0750},
		// everyone@ deny before owner@ allow: first match wins for all three
		{"everyone@:w::deny,owner@:rwx::allow,group@:rx::allow,everyone@:r::allow", 0554},
		// owner@ allow before everyone@ deny: owner keeps w
		{"owner@:rwx::allow,everyone@:w::deny,group@:rx::allow,everyone@:r::allow", 0754},
		// inherit-only entries are ignored
		{"everyone@:rwx:fdi:deny,owner@:rwx::allow", 0700},
		// a user entry for the owner counts as owner@, a group entry for the gid as group@
		{"user:1001:r::allow,group:0:x::allow,everyone@:w::allow", 0632},
		// ...but only when the ids match
		{"user:2000:r::allow,group:5:x::allow,everyone@:w::allow", 0222},
	}
	for _, c := range cases {
		if got := ModeFromACL(mustACL(t, c.acl), 1001, 0); got != c.want {
			t.Errorf("%s: mode %04o, want %04o", c.acl, got, c.want)
		}
	}
	// without ids, user/group entries never match
	if got := ModeFromACL(mustACL(t, "user:1001:r::allow,group:0:x::allow,everyone@:w::allow"), -1, -1); got != 0222 {
		t.Errorf("no ids: %04o", got)
	}
}

func TestChmod(t *testing.T) {
	a := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:rwx::allow,owner@:rwx:fd:allow,group@:rx::allow,everyone@:r:f:deny,"+TrivialFromMode(0755).String())
	// discard (ZFS default) and UFS: trivial ACL, everything lost
	for _, p := range []FSProps{ZFSDefaults, UFS} {
		got, err := Chmod(a, 0750, true, p)
		if err != nil || !got.Equal(TrivialFromMode(0750)) {
			t.Errorf("%v: %s %v", p, got, err)
		}
	}
	// passthrough: mode entries regenerated, inheritable special ones kept as
	// inherit-only, user/group entries untouched
	pt := zfs(InheritRestricted, ACLModePassthrough)
	got, err := Chmod(a, 0750, true, pt)
	if err != nil {
		t.Fatal(err)
	}
	tv := computeTrivial(0750)
	want := append(append(append(ACL{}, tv.head...), mustACL(t,
		"user:root:rwxp:fd:allow,group:wheel:rwx::allow,owner@:rwx:fdi:allow,everyone@:r:fi:deny")...), tv.tail...)
	if !got.Equal(want) {
		t.Fatalf("passthrough:\n got  %s\n want %s", got, want)
	}
	// on a file, inheritable special entries cannot exist; all special ones go
	af := mustACL(t, "user:root:rwxp::allow,owner@:rwx::allow,everyone@:r::deny,"+TrivialFromMode(0644).String())
	got, _ = Chmod(af, 0600, false, pt)
	if want := append(append(ACL{}, tv0600head(t)...), append(mustACL(t, "user:root:rwxp::allow"), computeTrivial(0600).tail...)...); !got.Equal(want) {
		t.Fatalf("passthrough file:\n got  %s\n want %s", got, want)
	}
	// groupmask: allow entries limited to the group bits (r-x for 0750)
	gm := zfs(InheritRestricted, ACLModeGroupmask)
	got, _ = Chmod(a, 0750, true, gm)
	want = append(append(append(ACL{}, tv.head...), mustACL(t,
		"user:root:r-x:fd:allow,group:wheel:r-x::allow,owner@:rwx:fdi:allow,everyone@:r:fi:deny")...), tv.tail...)
	if !got.Equal(want) {
		t.Fatalf("groupmask:\n got  %s\n want %s", got, want)
	}
	// restricted: refused unless trivial
	rs := zfs(InheritRestricted, ACLModeRestricted)
	if _, err := Chmod(a, 0750, true, rs); err == nil {
		t.Fatal("restricted accepted a non-trivial ACL")
	}
	if got, err := Chmod(TrivialFromMode(0644), 0600, false, rs); err != nil || !got.Equal(TrivialFromMode(0600)) {
		t.Fatalf("restricted trivial: %s %v", got, err)
	}
}

func tv0600head(t *testing.T) ACL { return computeTrivial(0600).head }

func TestParseMode(t *testing.T) {
	cases := []struct {
		spec  string
		cur   os.FileMode
		isDir bool
		want  os.FileMode
	}{
		{"750", 0, false, 0750},
		{"0644", 0, false, 0644},
		{"u+w", 0444, false, 0644},
		{"go-rwx", 0777, false, 0700},
		{"a=rx", 0600, false, 0555},
		{"=r", 0777, false, 0444},
		{"g=u", 0700, false, 0770},
		{"u+x,g+w", 0644, false, 0764},
		{"a+X", 0644, false, 0644}, // X: no x bit set, not a dir
		{"a+X", 0644, true, 0755},
		{"a+X", 0744, false, 0755},
		{"+w", 0644, false, 0666},
	}
	for _, c := range cases {
		got, err := ParseMode(c.spec, c.cur, c.isDir)
		if err != nil || got != c.want {
			t.Errorf("ParseMode(%q, %04o) = %04o, %v; want %04o", c.spec, c.cur, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "7777", "u+q", "x", "u", "12345"} {
		if _, err := ParseMode(bad, 0644, false); err == nil {
			t.Errorf("ParseMode(%q) accepted", bad)
		}
	}
}
