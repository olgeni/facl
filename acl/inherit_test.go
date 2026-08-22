package acl

import (
	"os"
	"strings"
	"testing"
)

func TestInheritModesParse(t *testing.T) {
	for m, n := range inheritNames {
		got, err := ParseInheritMode(n)
		if err != nil || got != m {
			t.Errorf("ParseInheritMode(%q) = %v, %v", n, got, err)
		}
		if m.String() != n {
			t.Errorf("%v.String() = %q", m, m.String())
		}
	}
	if _, err := ParseInheritMode("bogus"); err == nil {
		t.Error("bogus aclinherit accepted")
	}
	for m, n := range aclModeNames {
		got, err := ParseACLMode(n)
		if err != nil || got != m || m.String() != n {
			t.Errorf("ParseACLMode(%q) = %v, %v", n, got, err)
		}
	}
	if ZFSDefaults.String() != "ZFS aclinherit=restricted aclmode=discard" || UFS.String() == "" {
		t.Errorf("String: %q / %q", ZFSDefaults, UFS)
	}
}

func zfs(inh InheritMode, mode ACLMode) FSProps { return FSProps{ZFS: true, Inherit: inh, Mode: mode} }

func TestInheritEntriesModes(t *testing.T) {
	parent := mustACL(t, "user:root:rwxpCo:fd:allow,group:wheel:rwxCo:fd:deny,owner@:rwxpaARWcCos:f:allow")
	cases := []struct {
		name      string
		props     FSProps
		isDir     bool
		mode      os.FileMode
		want      string
		needChmod bool
	}{
		{"passthrough file", Passthrough, false, 0644,
			"user:root:rwxpCo:I:allow,group:wheel:rwxCo:I:deny,owner@:rwxpaARWcCos:I:allow", false},
		{"passthrough dir (owner@ is file-inherit only → inherit-only, so mode entries still needed)", Passthrough, true, 0755,
			"user:root:rwxpCo:fdI:allow,group:wheel:rwxCo:fdI:deny,owner@:rwxpaARWcCos:fiI:allow", true},
		{"restricted file: C/o stripped from allow only", ZFSDefaults, false, 0644,
			"user:root:rwxp:I:allow,group:wheel:rwxCo:I:deny,owner@:rwxpaARWcs:I:allow", true},
		{"restricted dir", ZFSDefaults, true, 0755,
			"user:root:rwxp:fdI:allow,group:wheel:rwxCo:fdI:deny,owner@:rwxpaARWcs:fiI:allow", true},
		{"noallow", zfs(InheritNoAllow, ACLModeDiscard), false, 0644,
			"group:wheel:rwxCo:I:deny", true},
		{"discard", zfs(InheritDiscard, ACLModeDiscard), true, 0755, "", true},
		{"passthrough-x file without x bits", zfs(InheritPassthroughX, ACLModeDiscard), false, 0644,
			"user:root:rwpCo:I:allow,group:wheel:rwxCo:I:deny,owner@:rwpaARWcCos:I:allow", false},
		{"passthrough-x file with an x bit", zfs(InheritPassthroughX, ACLModeDiscard), false, 0754,
			"user:root:rwxpCo:I:allow,group:wheel:rwxCo:I:deny,owner@:rwxpaARWcCos:I:allow", false},
		{"passthrough-x dir", zfs(InheritPassthroughX, ACLModeDiscard), true, 0644,
			"user:root:rwxpCo:fdI:allow,group:wheel:rwxCo:fdI:deny,owner@:rwxpaARWcCos:fiI:allow", true},
		{"groupmask + restricted trims allow entries to the group mode", zfs(InheritRestricted, ACLModeGroupmask), false, 0650,
			"user:root:r-x:I:allow,group:wheel:rwxCo:I:deny,owner@:r-x---a-R-c--s:I:allow", true},
		{"groupmask dir: effective entries trimmed, the inherit-only one (file-inherit only) kept whole", zfs(InheritRestricted, ACLModeGroupmask), true, 0750,
			"user:root:r-x:fdI:allow,group:wheel:rwxCo:fdI:deny,owner@:rwxpaARWcs:fiI:allow", true},
		{"groupmask + passthrough does not trim", zfs(InheritPassthrough, ACLModeGroupmask), false, 0650,
			"user:root:rwxpCo:I:allow,group:wheel:rwxCo:I:deny,owner@:rwxpaARWcCos:I:allow", false},
		{"aclmode=restricted: no mode entries when something is inherited", zfs(InheritRestricted, ACLModeRestricted), false, 0644,
			"user:root:rwxp:I:allow,group:wheel:rwxCo:I:deny,owner@:rwxpaARWcs:I:allow", false},
		{"ufs: special tags skipped, write bits stripped, masked by group mode", UFS, false, 0640,
			"user:root:r:I:allow,group:wheel:rwxCo:I:deny", true},
		{"ufs dir", UFS, true, 0750,
			"user:root:r-x:fdI:allow,group:wheel:rwxCo:fdI:deny", true},
	}
	for _, c := range cases {
		got, chmod := InheritEntries(parent, c.isDir, c.mode, c.props)
		if !got.Equal(mustACL(t, c.want)) || chmod != c.needChmod {
			t.Errorf("%s:\n got  %s (chmod=%v)\n want %s (chmod=%v)", c.name, got, chmod, c.want, c.needChmod)
		}
	}
	// aclmode=restricted with nothing inherited still gets the mode entries
	if _, chmod := InheritEntries(mustACL(t, "user:root:r::allow"), false, 0644, zfs(InheritRestricted, ACLModeRestricted)); !chmod {
		t.Error("aclmode=restricted, nothing inherited: need_chmod should be true")
	}
	// passthrough: a dir-inheritable owner@ entry makes the mode come from the ACL
	if _, chmod := InheritEntries(mustACL(t, "owner@:rwx:d:allow"), true, 0755, Passthrough); chmod {
		t.Error("passthrough owner@:d on dir: need_chmod should be false")
	}
	// ufs: inherit-only entries keep their permissions, no_propagate stops
	got, _ := InheritEntries(mustACL(t, "user:root:rwxpCo:f:allow,group:wheel:rwxCo:fdn:allow,user:0:r:fn:allow"), true, 0700, UFS)
	if want := mustACL(t, "user:root:rwxpCo:fiI:allow,group:wheel:-----------:I:allow"); !got.Equal(want) {
		t.Errorf("ufs dir:\n got  %s\n want %s", got, want)
	}
}

func TestNewChildACLLayout(t *testing.T) {
	parent := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:w:f:deny")
	// mode 0046: owner@ deny entries go before the inherited entries, the
	// three allow entries after (zfs_acl_chmod layout)
	got := NewChildACL(parent, false, 0046, ZFSDefaults)
	tv := computeTrivial(0046)
	if len(tv.head) == 0 {
		t.Fatal("test needs a mode with head entries")
	}
	want := append(append(append(ACL{}, tv.head...), mustACL(t, "user:root:rwxp:I:allow,group:wheel:w:I:deny")...), tv.tail...)
	if !got.Equal(want) {
		t.Fatalf("layout:\n got  %s\n want %s", got, want)
	}
	if !got.Equal(append(append(tv.head, mustACL(t, "user:root:rwxp:I:allow,group:wheel:w:I:deny")...), tv.tail...)) {
		t.Fatal("layout mismatch")
	}
	// TrivialFromMode is head+tail
	if !TrivialFromMode(0046).Equal(append(append(ACL{}, tv.head...), tv.tail...)) {
		t.Fatal("TrivialFromMode != head+tail")
	}
	// nothing inheritable → plain trivial ACL
	if !NewChildACL(mustACL(t, "user:root:r::allow"), true, 0755, ZFSDefaults).Equal(TrivialFromMode(0755)) {
		t.Fatal("no inheritable entries should give the trivial ACL")
	}
	// passthrough with mode entries inherited: only the inherited entries
	got = NewChildACL(mustACL(t, "owner@:rwx:fd:allow,everyone@:r:fd:allow"), false, 0600, Passthrough)
	if want := mustACL(t, "owner@:rwx:I:allow,everyone@:r:I:allow"); !got.Equal(want) {
		t.Fatalf("passthrough child:\n got  %s\n want %s", got, want)
	}
	// Inherit() is the passthrough inherited part
	if !Inherit(parent, true).Equal(mustACL(t, "user:root:rwxp:fdI:allow,group:wheel:w:fiI:deny")) {
		t.Fatalf("Inherit = %s", Inherit(parent, true))
	}
}

func TestParseFSProps(t *testing.T) {
	good := map[string]FSProps{
		"zfs":                         ZFSDefaults,
		"ufs":                         UFS,
		"ZFS:passthrough":             zfs(InheritPassthrough, ACLModeDiscard),
		"zfs:passthrough-x,groupmask": zfs(InheritPassthroughX, ACLModeGroupmask),
		" zfs:noallow,restricted ":    zfs(InheritNoAllow, ACLModeRestricted),
	}
	for in, want := range good {
		got, err := ParseFSProps(in)
		if err != nil || got != want {
			t.Errorf("ParseFSProps(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "ext4", "zfs:ufs", "zfs:restricted,nope", "zfs:a,b,c", "ufs:x", "zfs:"} {
		if _, err := ParseFSProps(bad); err == nil {
			t.Errorf("ParseFSProps(%q): expected an error", bad)
		}
	}
}

func TestNFSProps(t *testing.T) {
	parent := mustACL(t, "user:root:rwxpCo:fd:allow,group:wheel:rwxCo:f:deny")
	// inherited entries carry no I flag through NFS, the rest is the server's (assumed ZFS) rule
	got, chmod := InheritEntries(parent, true, 0755, NFSDefaults)
	if want := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:rwxCo:fi:deny"); !got.Equal(want) || !chmod {
		t.Errorf("NFS dir inherit:\n got  %s (chmod=%v)\n want %s", got, chmod, want)
	}
	// -fs override: the server's semantics change, the wire restrictions stay
	pt := zfs(InheritPassthrough, ACLModeDiscard)
	pt.NFS = true
	got, _ = InheritEntries(parent, false, 0644, pt)
	if want := mustACL(t, "user:root:rwxpCo:I:allow,group:wheel:rwxCo:I:deny"); !got.Equal(NFSDefaults.Normalize(want, false)) {
		t.Errorf("NFS passthrough file inherit: %s", got)
	}
	// Normalize: I flag never, delete_child only on directories
	a := mustACL(t, "user:root:rwxpDd:I:allow,group:wheel:D:fdI:deny")
	if got, want := NFSDefaults.Normalize(a, false), mustACL(t, "user:root:rwxpd::allow,group:wheel:-:fd:deny"); !got.Equal(want) {
		t.Errorf("Normalize(file) = %s, want %s", got, want)
	}
	if got, want := NFSDefaults.Normalize(a, true), mustACL(t, "user:root:rwxpDd::allow,group:wheel:D:fd:deny"); !got.Equal(want) {
		t.Errorf("Normalize(dir) = %s, want %s", got, want)
	}
	if got := ZFSDefaults.Normalize(a, false); !got.Equal(a) {
		t.Errorf("Normalize on ZFS changed the ACL: %s", got)
	}
	// words
	if s := NFSDefaults.String(); !strings.Contains(s, "NFS") || !strings.Contains(s, "assuming") || !strings.Contains(s, "-fs") {
		t.Errorf("String() = %q", s)
	}
	if s := pt.String(); !strings.Contains(s, "NFS") || strings.Contains(s, "assuming") || !strings.Contains(s, "passthrough") {
		t.Errorf("String() = %q", s)
	}
	if d := NFSDefaults.Describe(); !strings.Contains(d, "server") || !strings.Contains(d, "write_acl") {
		t.Errorf("Describe() = %q", d)
	}
	if NFSDefaults.OwnerImplied() != OwnerImpliedZFS || UFS.OwnerImplied() != OwnerImpliedGeneric {
		t.Error("OwnerImplied")
	}
	// ResolveProps: override replaces the semantics, detection keeps the NFS flag (not NFS here)
	r := ResolveProps(t.TempDir(), &pt)
	if r.NFS || r.Assumed || r.Inherit != InheritPassthrough {
		t.Errorf("ResolveProps = %v", r)
	}
	// withoutEntries: first equal entry removed once
	a = mustACL(t, "user:root:r::allow,user:root:r::allow,group:wheel:w::deny")
	if got := withoutEntries(a, mustACL(t, "user:root:r::allow,everyone@:r::allow")); !got.Equal(mustACL(t, "user:root:r::allow,group:wheel:w::deny")) {
		t.Errorf("withoutEntries = %s", got)
	}
}
