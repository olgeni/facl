package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olgeni/facl/acl"
)

func nfs4Dir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if ok, err := acl.IsNFSv4(dir); err != nil || !ok {
		t.Skip("temp dir is not on an NFSv4 ACL file system")
	}
	return dir
}

func TestJSONOutput(t *testing.T) {
	dir := nfs4Dir(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(sub, "f")
	if err := os.WriteFile(f, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := acl.RunSetfacl([]string{"-a", "0", "user:daemon:rwxp:fd:allow"}, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := acl.RunSetfacl([]string{"-b"}, []string{sub}); err != nil { // drift: sub lost the inherited entry
		t.Fatal(err)
	}

	// -json (listing)
	var out bytes.Buffer
	if rc := runCLI(cliOptions{json: true}, []string{dir, f}, &out, strings.NewReader("")); rc != 0 {
		t.Fatalf("listing rc=%d: %s", rc, out.String())
	}
	var l jsonListing
	if err := json.Unmarshal(out.Bytes(), &l); err != nil {
		t.Fatalf("listing: %v\n%s", err, out.String())
	}
	if len(l.Files) != 2 || l.Files[0].Type != "directory" || l.Files[1].Type != "file" || l.Files[0].Mode != "0755" {
		t.Fatalf("listing files = %+v", l.Files)
	}
	e := l.Files[0].ACL[0]
	if e.Tag != "user" || e.Name != "daemon" || e.ID == nil || *e.ID != 1 || e.Perms != "rwxp" || e.Flags != "fd" || e.Type != "allow" || !strings.HasPrefix(e.Text, "user:daemon:rwxp") {
		t.Fatalf("entry = %+v", e)
	}
	if l.FS.ACLInherit == "" {
		t.Fatalf("filesystem = %+v", l.FS)
	}

	// -json -effective
	out.Reset()
	if rc := runCLI(cliOptions{json: true, effective: "user:daemon"}, []string{dir}, &out, strings.NewReader("")); rc != 0 {
		t.Fatalf("effective rc=%d: %s", rc, out.String())
	}
	var ed jsonEffectiveDoc
	if err := json.Unmarshal(out.Bytes(), &ed); err != nil {
		t.Fatalf("effective: %v\n%s", err, out.String())
	}
	if len(ed.Files) != 1 || ed.Files[0].Identity.Label != "user:daemon" || len(ed.Files[0].Permissions) != acl.NumPerms {
		t.Fatalf("effective = %+v", ed.Files)
	}
	if p := ed.Files[0].Permissions[0]; p.Perm != "read_data" || p.Verdict != "allowed" || !p.Granted || p.Entry == nil || *p.Entry != 0 {
		t.Fatalf("read_data = %+v", p)
	}
	if !strings.Contains(ed.Files[0].Granted, "rwxp") {
		t.Fatalf("granted = %q", ed.Files[0].Granted)
	}

	// -json -audit: drift under dir → exit 3, report in JSON
	out.Reset()
	rc := runCLI(cliOptions{json: true, audit: true}, []string{dir}, &out, strings.NewReader(""))
	if rc != 3 {
		t.Fatalf("audit rc=%d: %s", rc, out.String())
	}
	var ad jsonAuditDoc
	if err := json.Unmarshal(out.Bytes(), &ad); err != nil {
		t.Fatalf("audit: %v\n%s", err, out.String())
	}
	if len(ad.Reports) != 1 || ad.Reports[0].Clean || len(ad.Reports[0].Drifts) != 2 || ad.Reports[0].Examined != 2 {
		t.Fatalf("audit = %+v", ad.Reports)
	}
	d := ad.Reports[0].Drifts[0]
	if d.Path != sub || d.Type != "directory" || len(d.Has) != 0 || len(d.ShouldHave) != 1 || d.ShouldHave[0].Flags != "fdI" {
		t.Fatalf("drift = %+v", d)
	}

	// -json is refused for the mutating modes
	out.Reset()
	if rc := runCLI(cliOptions{json: true, set: "owner@:rwxp::allow"}, []string{dir}, &out, strings.NewReader("")); rc != 1 {
		t.Fatalf("-json -set rc=%d", rc)
	}
	if rc := runCLI(cliOptions{json: true, audit: true, fix: true}, []string{dir}, &out, strings.NewReader("")); rc != 1 {
		t.Fatalf("-json -audit -fix rc=%d", rc)
	}
}
