package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olgeni/facl/acl"
)

// run is runCLI with captured output; stdin is the given text.
func run(t *testing.T, o cliOptions, stdin string, paths ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	rc := runCLI(o, paths, &out, strings.NewReader(stdin))
	return rc, out.String()
}

func mustLoad(t *testing.T, p string) *acl.FileInfo {
	t.Helper()
	fi, err := acl.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestCLIEdits(t *testing.T) {
	dir := nfs4Dir(t)
	sub := filepath.Join(dir, "sub")
	f := filepath.Join(dir, "f")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, nil, 0644); err != nil {
		t.Fatal(err)
	}
	// -add on a dir and a file at once: the file gets the entry without flags
	if rc, out := run(t, cliOptions{add: "user:daemon:rwxp:fd:allow", yes: true}, "", sub, f); rc != 0 {
		t.Fatalf("add rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, sub).ACL; got[0].String() != "user:daemon:rwxp----------:fd-----:allow" {
		t.Fatalf("sub after add: %s", got)
	}
	if got := mustLoad(t, f).ACL; got[0].String() != "user:daemon:rwxp----------:-------:allow" {
		t.Fatalf("f after add: %s", got)
	}
	// -check: nothing to change now → 0; a different edit → 3
	if rc, _ := run(t, cliOptions{add: "user:daemon:rwxp:fd:allow", check: true}, "", sub); rc != 0 {
		// adding again inserts a second entry: that IS a change. Use -modify for idempotence.
		if rc != 3 {
			t.Fatalf("check rc=%d", rc)
		}
	}
	if rc, _ := run(t, cliOptions{modify: "user:daemon:rwxp:fd:allow", check: true}, "", sub); rc != 0 {
		t.Fatalf("modify same entry: check rc=%d, want 0", rc)
	}
	// -modify replaces in place
	if rc, out := run(t, cliOptions{modify: "user:daemon:r:fd:allow", yes: true}, "", sub, f); rc != 0 {
		t.Fatalf("modify rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, sub).ACL; got[0].String() != "user:daemon:r-------------:fd-----:allow" || len(got) != 4 {
		t.Fatalf("sub after modify: %s", got)
	}
	// -modify with a new principal inserts at -at
	if rc, _ := run(t, cliOptions{modify: "group:wheel:r::deny", at: 1, yes: true}, "", sub); rc != 0 {
		t.Fatal("modify insert")
	}
	if got := mustLoad(t, sub).ACL; got[1].Principal() != "group:wheel" || len(got) != 5 {
		t.Fatalf("sub after modify insert: %s", got)
	}
	// -remove by principal, idempotent; by index; out of range is an error
	if rc, _ := run(t, cliOptions{remove: "user:daemon,group:wheel", yes: true}, "", sub, f); rc != 0 {
		t.Fatal("remove")
	}
	if got := mustLoad(t, sub).ACL; len(got) != 3 || !acl.IsTrivial(got) {
		t.Fatalf("sub after remove: %s", got)
	}
	if rc, out := run(t, cliOptions{remove: "user:daemon", yes: true}, "", sub); rc != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("idempotent remove rc=%d\n%s", rc, out)
	}
	if rc, _ := run(t, cliOptions{remove: "7", yes: true}, "", sub); rc != 1 {
		t.Fatalf("remove out of range rc=%d", rc)
	}
	if rc, _ := run(t, cliOptions{remove: "0", dryRun: true}, "", sub); rc != 0 {
		t.Fatal("remove index dry run")
	}
	// -remove by full entry text
	run(t, cliOptions{add: "user:daemon:r::allow,user:daemon:w::deny", yes: true}, "", f)
	if rc, _ := run(t, cliOptions{remove: "user:daemon:w::deny", yes: true}, "", f); rc != 0 {
		t.Fatal("remove by text")
	}
	if got := mustLoad(t, f).ACL; len(got) != 4 || got[0].String() != "user:daemon:r-------------:-------:allow" {
		t.Fatalf("f after remove by text: %s", got)
	}
	// mutually exclusive
	if rc, _ := run(t, cliOptions{set: "owner@:rwx::allow", add: "user:daemon:r::allow"}, "", f); rc != 1 {
		t.Fatal("set+add should be refused")
	}
	// -add with -scope propagate: the subtree follows
	deep := filepath.Join(sub, "deep")
	os.Mkdir(deep, 0755)
	if rc, out := run(t, cliOptions{add: "user:daemon:rwxp:fd:allow", scope: "propagate", yes: true}, "", sub); rc != 0 {
		t.Fatalf("add propagate rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, deep).ACL; got[0].Principal() != "user:daemon" || got[0].Flags&acl.Inherited == 0 {
		t.Fatalf("deep after propagate: %s", got)
	}
}

func TestCLIFromCheckAndSources(t *testing.T) {
	dir := nfs4Dir(t)
	model := filepath.Join(dir, "model")
	target := filepath.Join(dir, "target")
	for _, d := range []string{model, target} {
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := acl.RunSetfacl([]string{"-a", "0", "user:daemon:rwxp:fd:allow,group:wheel:r:f:deny"}, []string{model}); err != nil {
		t.Fatal(err)
	}
	// -check before: 3; apply; -check after: 0
	if rc, _ := run(t, cliOptions{from: model, check: true}, "", target); rc != 3 {
		t.Fatalf("from check rc=%d", rc)
	}
	if rc, out := run(t, cliOptions{from: model, yes: true}, "", target); rc != 0 {
		t.Fatalf("from rc=%d\n%s", rc, out)
	}
	if !mustLoad(t, target).ACL.Equal(mustLoad(t, model).ACL) {
		t.Fatal("target != model")
	}
	if rc, out := run(t, cliOptions{from: model, check: true}, "", target); rc != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("from check after rc=%d\n%s", rc, out)
	}
	// -set @file:PATH in getfacl format, and @- from stdin
	aclFile := filepath.Join(dir, "web.acl")
	text := "# file: whatever\n# owner: x\nuser:daemon:r-x:fd:allow\nowner@:rwxp--aARWcCos::allow\ngroup@:r-x---a-R-c--s::allow\neveryone@:------a-R-c--s::allow\n"
	if err := os.WriteFile(aclFile, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
	if rc, out := run(t, cliOptions{set: "@file:" + aclFile, yes: true}, "", target); rc != 0 {
		t.Fatalf("set @file rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, target).ACL; len(got) != 4 || got[0].String() != "user:daemon:r-x-----------:fd-----:allow" {
		t.Fatalf("after @file: %s", got)
	}
	if rc, out := run(t, cliOptions{set: "@" + aclFile, check: true}, "", target); rc != 0 { // @/abs/path, same content
		t.Fatalf("set @/path check rc=%d\n%s", rc, out)
	}
	if rc, out := run(t, cliOptions{set: "@-", yes: true}, "user:daemon:rw:fd:allow,owner@:full_set::allow\n", target); rc != 0 {
		t.Fatalf("set @- rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, target).ACL; len(got) != 2 || got[0].String() != "user:daemon:rw------------:fd-----:allow" {
		t.Fatalf("after @-: %s", got)
	}
	// templates: -save, -show, -delete-template
	t.Setenv("FACL_STATE_DIR", filepath.Join(dir, "state"))
	if rc, _ := run(t, cliOptions{save: "tpl"}, "", target); rc != 0 {
		t.Fatal("save")
	}
	if rc, out := run(t, cliOptions{show: "tpl"}, ""); rc != 0 || !strings.Contains(out, "# template tpl: 2 entries") || !strings.Contains(out, "user:daemon:rw") {
		t.Fatalf("show rc=%d\n%s", rc, out)
	}
	if rc, out := run(t, cliOptions{deleteTemplate: "tpl"}, ""); rc != 0 || !strings.Contains(out, "Deleted") {
		t.Fatalf("delete rc=%d\n%s", rc, out)
	}
	if rc, _ := run(t, cliOptions{show: "tpl"}, ""); rc != 1 {
		t.Fatal("show after delete should fail")
	}
	// -effective with several principals
	if rc, out := run(t, cliOptions{effective: "user:daemon, group:wheel"}, "", target); rc != 0 || strings.Count(out, "effective access for") != 2 {
		t.Fatalf("effective multi rc=%d\n%s", rc, out)
	}
}

func TestCLIWhereDumpRestore(t *testing.T) {
	dir := nfs4Dir(t)
	root := filepath.Join(dir, "root")
	sub := filepath.Join(root, "sub")
	a := filepath.Join(root, "a")
	b := filepath.Join(sub, "b")
	c := filepath.Join(sub, "c")
	os.Mkdir(root, 0755)
	os.Mkdir(sub, 0755)
	for _, f := range []string{a, b, c} {
		os.WriteFile(f, nil, 0644)
	}
	os.Symlink("a", filepath.Join(root, "lnk"))
	if err := acl.RunSetfacl([]string{"-a", "0", "user:daemon:r::allow"}, []string{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := acl.RunSetfacl([]string{"-a", "0", "group:daemon:w::deny"}, []string{sub}); err != nil {
		t.Fatal(err)
	}
	// -where
	rc, out := run(t, cliOptions{where: "user:daemon"}, "", root)
	if rc != 0 {
		t.Fatalf("where rc=%d\n%s", rc, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// a and b name daemon, sub names group daemon (daemon is in it); third column: effective access
	if !strings.HasPrefix(lines[0], "# user:daemon: 3 of 5 object(s) under "+root) || !strings.Contains(lines[0], "1 symlink(s) skipped") {
		t.Fatalf("where header: %q", lines[0])
	}
	if len(lines) != 4 || !strings.HasPrefix(lines[1], a+"\tuser:daemon:r") || !strings.HasPrefix(lines[2], sub+"\tgroup:daemon:-w") || !strings.HasPrefix(lines[3], b+"\tuser:daemon:r") || strings.Count(lines[1], "\t") != 2 {
		t.Fatalf("where lines: %q", lines)
	}
	// -where -json
	rc, out = run(t, cliOptions{where: "group:daemon", json: true}, "", root)
	var wd jsonWhereDoc
	if rc != 0 || json.Unmarshal([]byte(out), &wd) != nil || wd.Query != "group:daemon" || wd.Examined != 5 || len(wd.Files) != 1 || wd.Files[0].Path != sub || len(wd.Skipped) != 1 {
		t.Fatalf("where json rc=%d: %+v\n%s", rc, wd, out)
	}
	// -where user:NAME matches by identity: group entries and owner@ count, with the effective access
	me, _ := user.Current()
	rc, out = run(t, cliOptions{where: "user:daemon"}, "", root)
	if rc != 0 || !strings.Contains(out, sub+"\tgroup:daemon:-w------------:-------:deny\t") { // daemon is in group daemon
		t.Fatalf("where by group membership rc=%d\n%s", rc, out)
	}
	rc, out = run(t, cliOptions{where: "user:" + me.Username, json: true}, "", root)
	var wm jsonWhereDoc
	if rc != 0 || json.Unmarshal([]byte(out), &wm) != nil || len(wm.Files) != 5 { // I own everything: owner@ applies everywhere
		t.Fatalf("where owner rc=%d: %d files\n%s", rc, len(wm.Files), out)
	}
	for _, f := range wm.Files {
		if f.Granted == "" || f.Summary == "" || f.Entries[0].Tag != "owner@" {
			t.Fatalf("where owner entry: %+v", f)
		}
	}
	// -nontrivial
	rc, out = run(t, cliOptions{nontrivial: true}, "", root)
	if rc != 0 || strings.Count(out, "\n") != 4 || !strings.Contains(out, sub+"\t") || !strings.Contains(out, a+"\t") || !strings.Contains(out, b+"\t") || strings.Contains(out, c+"\t") {
		t.Fatalf("nontrivial rc=%d\n%s", rc, out)
	}
	// bad principal
	if rc, _ := run(t, cliOptions{where: "nobody-in-particular"}, "", root); rc != 1 {
		t.Fatal("bad -where should fail")
	}
	// -dump
	rc, out = run(t, cliOptions{dump: true}, "", root)
	var snap jsonListing
	if rc != 0 || json.Unmarshal([]byte(out), &snap) != nil || len(snap.Files) != 5 || len(snap.Skipped) != 1 {
		t.Fatalf("dump rc=%d: %d files\n%s", rc, len(snap.Files), out)
	}
	snapFile := filepath.Join(dir, "snap.json")
	if err := os.WriteFile(snapFile, []byte(out), 0644); err != nil {
		t.Fatal(err)
	}
	// nothing changed: -restore -check → 0
	if rc, out := run(t, cliOptions{restore: snapFile, check: true}, ""); rc != 0 || !strings.Contains(out, "nothing to do") {
		t.Fatalf("restore check clean rc=%d\n%s", rc, out)
	}
	// drift: strip a, change sub; delete c
	acl.RunSetfacl([]string{"-b"}, []string{a})
	acl.RunSetfacl([]string{"-a", "0", "user:daemon:rwx::allow"}, []string{sub})
	os.Remove(c)
	rc, out = run(t, cliOptions{restore: snapFile, check: true}, "")
	if rc != 3 || !strings.Contains(out, "1 missing on disk") || !strings.Contains(out, "2 to change") {
		t.Fatalf("restore check drift rc=%d\n%s", rc, out)
	}
	// decline, then restore
	if rc, out := run(t, cliOptions{restore: snapFile}, "n\n"); rc != 2 || !strings.Contains(out, "Not applied") {
		t.Fatalf("restore decline rc=%d\n%s", rc, out)
	}
	if rc, out := run(t, cliOptions{restore: snapFile, yes: true}, ""); rc != 0 || !strings.Contains(out, "Restored 2 change(s)") {
		t.Fatalf("restore rc=%d\n%s", rc, out)
	}
	if got := mustLoad(t, a).ACL; got[0].String() != "user:daemon:r-------------:-------:allow" {
		t.Fatalf("a after restore: %s", got)
	}
	if got := mustLoad(t, sub).ACL; got[0].String() != "group:daemon:-w------------:-------:deny" || len(got) != 4 {
		t.Fatalf("sub after restore: %s", got)
	}
	if rc, _ := run(t, cliOptions{restore: snapFile, check: true}, ""); rc != 0 {
		t.Fatal("restore check after restore should be 0")
	}
	// ownership is part of the snapshot: make it claim another of my groups for a
	if len(strings.Fields(os.Getenv("SKIP"))) == 0 {
		gids, _ := os.Getgroups()
		other, cur := -1, mustLoad(t, a).GID
		for _, g := range gids {
			if g != cur {
				other = g
				break
			}
		}
		if other >= 0 {
			var s2 jsonListing
			raw, _ := os.ReadFile(snapFile)
			json.Unmarshal(raw, &s2)
			for i := range s2.Files {
				if s2.Files[i].Path == a {
					s2.Files[i].GID = other
				}
			}
			b2, _ := json.Marshal(s2)
			os.WriteFile(snapFile, b2, 0644)
			if rc, out := run(t, cliOptions{restore: snapFile, check: true}, ""); rc != 3 || !strings.Contains(out, "chown") {
				t.Fatalf("restore check ownership rc=%d\n%s", rc, out)
			}
			if rc, out := run(t, cliOptions{restore: snapFile, yes: true}, ""); rc != 0 || !strings.Contains(out, "Restored 1 change(s)") {
				t.Fatalf("restore ownership rc=%d\n%s", rc, out)
			}
			if mustLoad(t, a).GID != other {
				t.Fatal("group not restored")
			}
		}
	}
	// not a snapshot
	if rc, _ := run(t, cliOptions{restore: a}, ""); rc != 1 {
		t.Fatal("garbage snapshot should fail")
	}
}
