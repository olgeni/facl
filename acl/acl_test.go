package acl

import (
	"math/rand"
	"strings"
	"testing"
)

func mustEntry(t *testing.T, s string) Entry {
	t.Helper()
	e, err := ParseEntry(s)
	if err != nil {
		t.Fatalf("ParseEntry(%q): %v", s, err)
	}
	return e
}

func mustACL(t *testing.T, s string) ACL {
	t.Helper()
	a, err := ParseACL(s)
	if err != nil {
		t.Fatalf("ParseACL(%q): %v", s, err)
	}
	return a
}

func TestParseEntryRoundTrip(t *testing.T) {
	cases := []struct {
		in   string
		want Entry
		str  string // expected String(); "" means same as in
	}{
		{
			in:   "            owner@:rwxp--aARWcCos:-------:allow",
			want: Entry{Tag: TagOwner, ID: -1, Perms: FullSet &^ (DeleteChild | Delete)},
			str:  "owner@:rwxp--aARWcCos:-------:allow",
		},
		{
			in:   "group@:r-x---a-R-c--s:-------:allow",
			want: Entry{Tag: TagGroupObj, ID: -1, Perms: ReadSet | Execute | Synchronize},
		},
		{
			in:   "         user:root:rwxp----------:fd-----:allow:0",
			want: Entry{Tag: TagUser, Name: "root", ID: 0, Perms: ReadData | WriteData | Execute | AppendData, Flags: FileInherit | DirInherit},
			str:  "user:root:rwxp----------:fd-----:allow",
		},
		{
			in:   "group:wheel:r-x-----------:-di----:allow:0",
			want: Entry{Tag: TagGroup, Name: "wheel", ID: 0, Perms: ReadData | Execute, Flags: DirInherit | InheritOnly},
			str:  "group:wheel:r-x-----------:-di----:allow",
		},
		{
			in:   "everyone@:-w------------:f-i---I:deny",
			want: Entry{Tag: TagEveryone, ID: -1, Perms: WriteData, Flags: FileInherit | InheritOnly | Inherited, Deny: true},
		},
		{ // getfacl -n style numeric qualifier
			in:   "user:1002:r-------------:-------:allow",
			want: Entry{Tag: TagUser, ID: 1002, Perms: ReadData},
		},
		{ // short form as typed by a human
			in:   "u:bob:rwxp:fd:allow",
			want: Entry{Tag: TagUser, Name: "bob", ID: -1, Perms: ReadData | WriteData | Execute | AppendData, Flags: FileInherit | DirInherit},
			str:  "user:bob:rwxp----------:fd-----:allow",
		},
		{ // long form
			in:   "group:staff:read_data/execute/read_attributes:dir_inherit/inherit_only:deny",
			want: Entry{Tag: TagGroup, Name: "staff", ID: -1, Perms: ReadData | Execute | ReadAttributes, Flags: DirInherit | InheritOnly, Deny: true},
			str:  "group:staff:r-x---a-------:-di----:deny",
		},
		{ // permission sets
			in:   "owner@:full_set::allow",
			want: Entry{Tag: TagOwner, ID: -1, Perms: FullSet},
			str:  "owner@:rwxpDdaARWcCos:-------:allow",
		},
		{
			in:   "everyone@:modify_set::allow",
			want: Entry{Tag: TagEveryone, ID: -1, Perms: ModifySet},
			str:  "everyone@:rwxpDdaARWc--s:-------:allow",
		},
	}
	for _, c := range cases {
		got := mustEntry(t, c.in)
		if got != c.want {
			t.Errorf("ParseEntry(%q) = %+v, want %+v", c.in, got, c.want)
		}
		want := c.str
		if want == "" {
			want = strings.TrimSpace(c.in)
		}
		if got.String() != want {
			t.Errorf("String() of %q = %q, want %q", c.in, got.String(), want)
		}
		// round trip
		again := mustEntry(t, got.String())
		if !again.Equal(got) {
			t.Errorf("round trip of %q gave %q", c.in, again.String())
		}
	}
}

func TestParseEntryErrors(t *testing.T) {
	bad := []string{
		"",
		"user::rwx",                       // POSIX.1e
		"owner@:rwx:fd",                   // missing type
		"owner@:rwxq::allow",              // unknown perm
		"owner@:rwx:z:allow",              // unknown flag
		"owner@:rwx::maybe",               // unknown type
		"user:bob:rwx:allow",              // missing flags field
		"nobody@:rwx::allow",              // unknown tag
		"owner@:read_data/bogus::allow",   // unknown long perm
		"owner@:rwx:file_inherit/x:allow", // unknown long flag
	}
	for _, s := range bad {
		if _, err := ParseEntry(s); err == nil {
			t.Errorf("ParseEntry(%q) should fail", s)
		}
	}
}

func TestParseGetfacl(t *testing.T) {
	out := `# file: /tmp/x
# owner: olgeni
# group: olgeni
         user:root:rwxp----------:fd-----:allow:0
            owner@:rwxp--aARWcCos:-------:allow
            group@:r-x---a-R-c--s:-------:allow
         everyone@:r-x---a-R-c--s:-------:allow
# file: /tmp/y z
# owner: root
# group: wheel
            owner@:rw-p--aARWcCos:-------:allow
`
	infos, err := ParseGetfacl(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 {
		t.Fatalf("got %d files, want 2", len(infos))
	}
	if infos[0].Path != "/tmp/x" || infos[0].Owner != "olgeni" || infos[0].Group != "olgeni" || len(infos[0].ACL) != 4 {
		t.Errorf("file 0: %+v", infos[0])
	}
	if infos[0].ACL[0].Name != "root" || infos[0].ACL[0].ID != 0 {
		t.Errorf("file 0 entry 0: %+v", infos[0].ACL[0])
	}
	if infos[1].Path != "/tmp/y z" || infos[1].Owner != "root" || len(infos[1].ACL) != 1 {
		t.Errorf("file 1: %+v", infos[1])
	}
	// headerless (-q) output
	infos, err = ParseGetfacl("owner@:rwxp--aARWcCos:-------:allow\n")
	if err != nil || len(infos) != 1 || len(infos[0].ACL) != 1 {
		t.Errorf("headerless: %+v %v", infos, err)
	}
}

func TestPermSetsAndSummary(t *testing.T) {
	if FullSet.Short() != "rwxpDdaARWcCos" {
		t.Errorf("FullSet = %s", FullSet.Short())
	}
	if ModifySet.Short() != "rwxpDdaARWc--s" {
		t.Errorf("ModifySet = %s", ModifySet.Short())
	}
	if ReadSet.Short() != "r-----a-R-c---" {
		t.Errorf("ReadSet = %s", ReadSet.Short())
	}
	if WriteSet.Short() != "-w-p---A-W----" {
		t.Errorf("WriteSet = %s", WriteSet.Short())
	}
	cases := map[Perm]string{
		FullSet:                           "Full control",
		ModifySet:                         "Modify",
		ReadSet | Execute | Synchronize:   "Read & execute",
		ReadSet | Synchronize:             "Read",
		WriteSet:                          "Write",
		ReadData:                          "Special",
		0:                                 "None",
		FullSet &^ (DeleteChild | Delete): "Special", // trivial owner@ for mode 7
	}
	for p, want := range cases {
		if got := Summary(p); got != want {
			t.Errorf("Summary(%s) = %q, want %q", p.Short(), got, want)
		}
	}
	if got := (ReadData | Execute).Long(); got != "read_data/execute" {
		t.Errorf("Long = %q", got)
	}
}

func TestAppliesTo(t *testing.T) {
	for a := AppliesTo(0); a < NumAppliesTo; a++ {
		e := Entry{Tag: TagOwner, Flags: NoPropagate | Inherited}
		e.SetAppliesTo(a)
		if e.AppliesTo() != a {
			t.Errorf("%v: round trip gave %v", a, e.AppliesTo())
		}
		if e.Flags&(NoPropagate|Inherited) != NoPropagate|Inherited {
			t.Errorf("%v: SetAppliesTo clobbered n/I flags: %s", a, e.Flags.Short())
		}
	}
	tests := map[string]AppliesTo{
		"-------": ThisFolderOnly,
		"fd-----": ThisFolderSubfoldersFiles,
		"-d-----": ThisFolderAndSubfolders,
		"f------": ThisFolderAndFiles,
		"fdi----": SubfoldersAndFilesOnly,
		"-di----": SubfoldersOnly,
		"f-i----": FilesOnly,
		"fd-n--I": ThisFolderSubfoldersFiles,
		"--i----": ThisFolderOnly, // invalid combo
	}
	for s, want := range tests {
		f, err := ParseFlags(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := AppliesToFromFlags(f); got != want {
			t.Errorf("AppliesToFromFlags(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestTrivialFromMode(t *testing.T) {
	// goldens observed from getfacl on ZFS
	cases := map[uint32]string{
		0755: "owner@:rwxp--aARWcCos:-------:allow,group@:r-x---a-R-c--s:-------:allow,everyone@:r-x---a-R-c--s:-------:allow",
		0644: "owner@:rw-p--aARWcCos:-------:allow,group@:r-----a-R-c--s:-------:allow,everyone@:r-----a-R-c--s:-------:allow",
		0700: "owner@:rwxp--aARWcCos:-------:allow,group@:------a-R-c--s:-------:allow,everyone@:------a-R-c--s:-------:allow",
		// owner has less than group/others: PSARC algorithm emits deny entries
		0046: "owner@:rw-p----------:-------:deny,group@:-w-p----------:-------:deny,owner@:------aARWcCos:-------:allow,group@:r-----a-R-c--s:-------:allow,everyone@:rw-p--a-R-c--s:-------:allow",
		0577: "owner@:-w-p----------:-------:deny,owner@:r-x---aARWcCos:-------:allow,group@:rwxp--a-R-c--s:-------:allow,everyone@:rwxp--a-R-c--s:-------:allow",
		0457: "owner@:-wxp----------:-------:deny,group@:-w-p----------:-------:deny,owner@:r-----aARWcCos:-------:allow,group@:r-x---a-R-c--s:-------:allow,everyone@:rwxp--a-R-c--s:-------:allow",
	}
	for mode, want := range cases {
		got := TrivialFromMode(fsMode(mode))
		if got.String() != want {
			t.Errorf("TrivialFromMode(%04o) =\n %s\nwant\n %s", mode, got, want)
		}
	}
}

func TestInheritGoldens(t *testing.T) {
	// observed on ZFS: parent ACL and what a new subdir / file got (inherited part only)
	parent := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:r-x:di:allow,everyone@:w:fi:deny,owner@:rwxp--aARWcCos::allow")
	wantDir := "user:root:rwxp----------:fd----I:allow,group:wheel:r-x-----------:-d----I:allow,everyone@:-w------------:f-i---I:deny"
	wantFile := "user:root:rwxp----------:------I:allow,everyone@:-w------------:------I:deny"
	if got := Inherit(parent, true).String(); got != wantDir {
		t.Errorf("Inherit(dir) =\n %s\nwant\n %s", got, wantDir)
	}
	if got := Inherit(parent, false).String(); got != wantFile {
		t.Errorf("Inherit(file) =\n %s\nwant\n %s", got, wantFile)
	}

	// no_propagate variants (per zfs_acl_inherit / zfs_ace_can_use)
	cases := []struct{ parent, dir, file string }{
		{"user:root:r:fdn:allow", "user:root:r-------------:------I:allow", "user:root:r-------------:------I:allow"},
		{"user:root:r:dn:allow", "user:root:r-------------:------I:allow", ""},
		{"user:root:r:fn:allow", "", "user:root:r-------------:------I:allow"},
		{"user:root:r:fdin:allow", "user:root:r-------------:------I:allow", "user:root:r-------------:------I:allow"},
		{"user:root:r:fdi:allow", "user:root:r-------------:fd----I:allow", "user:root:r-------------:------I:allow"},
		{"user:root:r:d:allow", "user:root:r-------------:-d----I:allow", ""},
		{"user:root:r:f:allow", "user:root:r-------------:f-i---I:allow", "user:root:r-------------:------I:allow"},
		{"user:root:r::allow", "", ""},
		{"user:root:r:I:allow", "", ""}, // inherited-but-not-inheritable entries stop here
		{"user:root:r:fdI:allow", "user:root:r-------------:fd----I:allow", "user:root:r-------------:------I:allow"},
	}
	for _, c := range cases {
		p := mustACL(t, c.parent)
		if got := Inherit(p, true).String(); got != c.dir {
			t.Errorf("Inherit(%s, dir) = %q, want %q", c.parent, got, c.dir)
		}
		if got := Inherit(p, false).String(); got != c.file {
			t.Errorf("Inherit(%s, file) = %q, want %q", c.parent, got, c.file)
		}
	}
}

func TestDiffSpecific(t *testing.T) {
	trivial := "owner@:rwxp--aARWcCos::allow,group@:r-x---a-R-c--s::allow,everyone@:r-x---a-R-c--s::allow"
	cases := []struct {
		old, new string
		args     string
	}{
		{trivial, trivial, ""},
		{trivial, "user:root:r::allow," + trivial, "-a 0 user:root:r-------------:-------:allow"},
		{trivial, trivial + ",user:root:r::allow", "-a 3 user:root:r-------------:-------:allow"},
		{trivial, "owner@:rwxp--aARWcCos::allow,everyone@:r-x---a-R-c--s::allow", "-x 1"},
		{ // modify one entry in place
			trivial,
			"owner@:rwxp--aARWcCos::allow,group@:rwxp--a-R-c--s::allow,everyone@:r-x---a-R-c--s::allow",
			"-x 1 -a 1 group@:rwxp--a-R-c--s:-------:allow",
		},
		{ // reorder
			"owner@:r::allow,group@:r::allow",
			"group@:r::allow,owner@:r::allow",
			"-x 0 -a 1 owner@:r-------------:-------:allow",
		},
		{ // consecutive insertions are merged into one -a
			trivial,
			"user:root:r::allow,user:1:w::deny," + trivial,
			"-a 0 user:root:r-------------:-------:allow,user:1:-w------------:-------:deny",
		},
		{ // full replacement
			trivial,
			"user:root:r::allow",
			"-x 2 -x 1 -x 0 -a 0 user:root:r-------------:-------:allow",
		},
	}
	for _, c := range cases {
		old, nw := mustACL(t, c.old), mustACL(t, c.new)
		ed := Diff(old, nw)
		if got := strings.Join(ed.Args(), " "); got != c.args {
			t.Errorf("Diff(%s -> %s).Args = %q, want %q", c.old, c.new, got, c.args)
		}
		if !ed.Apply(old).Equal(nw) {
			t.Errorf("Apply(Diff) mismatch for %s -> %s: got %s", c.old, c.new, ed.Apply(old))
		}
		if (c.args == "") != ed.Empty() {
			t.Errorf("Empty() mismatch for %s -> %s", c.old, c.new)
		}
	}
}

func TestDiffRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	pool := mustACL(t, strings.Join([]string{
		"owner@:rwxp--aARWcCos::allow", "group@:r-x---a-R-c--s::allow", "everyone@:r-x---a-R-c--s::allow",
		"user:root:rwxp:fd:allow", "user:root:rwxp:fdi:allow", "user:1:r::deny", "group:wheel:r-x:di:allow",
		"everyone@:w:fi:deny", "owner@:rwx:fdn:deny", "user:2:full_set::allow", "group:0:modify_set:f:allow",
	}, ","))
	gen := func() ACL {
		n := rng.Intn(8)
		a := make(ACL, n)
		for i := range a {
			a[i] = pool[rng.Intn(len(pool))]
		}
		return a
	}
	for i := 0; i < 2000; i++ {
		old, nw := gen(), gen()
		ed := Diff(old, nw)
		if got := ed.Apply(old); !got.Equal(nw) {
			t.Fatalf("iteration %d: Diff(%s -> %s) = %v applied gives %s", i, old, nw, ed.Args(), got)
		}
		// removals must be strictly descending, insertions strictly ascending
		for k := 1; k < len(ed.Removals); k++ {
			if ed.Removals[k] >= ed.Removals[k-1] {
				t.Fatalf("removals not descending: %v", ed.Removals)
			}
		}
		for k := 1; k < len(ed.Insertions); k++ {
			if ed.Insertions[k].Pos <= ed.Insertions[k-1].Pos {
				t.Fatalf("insertions not ascending: %v", ed.Insertions)
			}
		}
		// minimality sanity: edits <= len(old)+len(new)
		ins := 0
		for _, x := range ed.Insertions {
			ins += len(x.Entries)
		}
		if len(ed.Removals)+ins > len(old)+len(nw) {
			t.Fatalf("edit script too large")
		}
	}
}

func TestValidate(t *testing.T) {
	// the kernel's entry limit: 124 is fine, 125 is refused with a clear message
	big := make(ACL, 0, MaxEntries+1)
	for i := 0; i < MaxEntries; i++ {
		e := NewEntry(TagUser)
		e.ID, e.Name, e.Perms = 10000+i, "", ReadData
		big = append(big, e)
	}
	if err := big.Validate(true); err != nil {
		t.Errorf("%d entries should validate: %v", MaxEntries, err)
	}
	big = append(big, NewEntry(TagEveryone))
	if err := big.Validate(true); err == nil || !strings.Contains(err.Error(), "at most 124") {
		t.Errorf("%d entries: err = %v, want the ACL_MAX_ENTRIES message", MaxEntries+1, err)
	}
	if err := (ACL{}).Validate(true); err == nil {
		t.Error("empty ACL should be invalid")
	}
	if err := mustACL(t, "owner@:r:fd:allow").Validate(false); err == nil {
		t.Error("inheritance flags on a file should be invalid")
	}
	if err := mustACL(t, "owner@:r:fdI:allow").Validate(true); err != nil {
		t.Error(err)
	}
	if err := mustACL(t, "owner@:r:I:allow").Validate(false); err != nil {
		t.Error("I flag alone must be valid on files:", err)
	}
	if err := mustACL(t, "owner@:r:i:allow").Validate(true); err == nil {
		t.Error("inherit_only alone should be invalid")
	}
	if err := (ACL{{Tag: TagUser, ID: -1}}).Validate(true); err == nil {
		t.Error("user entry without qualifier should be invalid")
	}
}

func TestGroups(t *testing.T) {
	triv := mustACL(t, "owner@:r::allow")
	other := mustACL(t, "owner@:w::allow")
	p := &Plan{Steps: []Step{
		{Path: "a", Old: triv, New: other, Edit: Diff(triv, other)},
		{Path: "b", Old: triv, New: triv, Edit: Diff(triv, triv)}, // unchanged
		{Path: "c", Old: other, New: triv, Edit: Diff(other, triv)},
		{Path: "d", Old: triv, New: other, Edit: Diff(triv, other)},
	}}
	g := p.Groups()
	if len(g) != 2 {
		t.Fatalf("got %d groups, want 2: %+v", len(g), g)
	}
	if strings.Join(g[0].Files, ",") != "a,d" || strings.Join(g[1].Files, ",") != "c" {
		t.Errorf("bad grouping: %+v", g)
	}
	if len(p.Changed()) != 3 {
		t.Errorf("Changed = %d", len(p.Changed()))
	}
}

func TestParsePrincipal(t *testing.T) {
	e, err := ParsePrincipal("owner@")
	if err != nil || e.Tag != TagOwner {
		t.Errorf("owner@: %+v %v", e, err)
	}
	e, err = ParsePrincipal("user:root")
	if err != nil || e.Tag != TagUser || e.ID != 0 || e.Name != "root" {
		t.Errorf("user:root: %+v %v", e, err)
	}
	e, err = ParsePrincipal("g:0")
	if err != nil || e.Tag != TagGroup || e.ID != 0 || e.Name != "wheel" {
		t.Errorf("g:0: %+v %v", e, err)
	}
	for _, bad := range []string{"", "root", "user:", "user:no-such-user-xyz", "mask:x", "user:bob:r"} {
		if _, err := ParsePrincipal(bad); err == nil {
			t.Errorf("ParsePrincipal(%q) should fail", bad)
		}
	}
}

func TestCommandLine(t *testing.T) {
	got := CommandLine([]string{"-x", "1", "-a", "0", "user:bob:r:fd:allow"}, "/tmp/a b")
	want := "setfacl -x 1 -a 0 user:bob:r:fd:allow '/tmp/a b'"
	if got != want {
		t.Errorf("CommandLine = %q, want %q", got, want)
	}
	if ShellQuote("it's") != `'it'\''s'` {
		t.Errorf("ShellQuote = %q", ShellQuote("it's"))
	}
}

func TestParseEntryAuditAlarm(t *testing.T) {
	for _, s := range []string{"owner@:r:S:audit", "group:wheel:w:F:alarm", "everyone@:r::audit"} {
		_, err := ParseEntry(s)
		if err == nil || !strings.Contains(err.Error(), "not supported by the FreeBSD kernel") {
			t.Errorf("ParseEntry(%q) = %v, want kernel-unsupported error", s, err)
		}
	}
	// the S/F audit flag columns printed by getfacl are still tolerated on allow/deny
	if e, err := ParseEntry("owner@:r:---S---:allow"); err != nil || e.Flags != 0 {
		t.Errorf("S flag column: %+v %v", e, err)
	}
}
