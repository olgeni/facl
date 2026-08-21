package acl

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTemplatesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FACL_STATE_DIR", dir)
	a := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:r:fi:deny,"+TrivialFromMode(0755).String())
	from := &FileInfo{Path: "/srv/www", IsDir: true, Mode: 0755 | os.ModeDir, Owner: "www", Group: "www"}
	p, err := SaveTemplate("web-project", a, from)
	if err != nil {
		t.Fatal(err)
	}
	if p != filepath.Join(dir, "web-project.acl") {
		t.Fatalf("path = %s", p)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Errorf("template mode %o, want 0600", st.Mode().Perm())
	}
	tp, err := LoadTemplate("web-project")
	if err != nil {
		t.Fatal(err)
	}
	if !tp.Entries.Equal(a) || tp.From != "/srv/www" || tp.Kind != "directory" || tp.Saved.IsZero() {
		t.Fatalf("loaded: %+v", tp)
	}
	// yank register is just a template named "yank"
	if _, err := SaveTemplate(YankName, a[:2], nil); err != nil {
		t.Fatal(err)
	}
	list, err := ListTemplates()
	if err != nil || len(list) != 2 || list[0].Name != "web-project" || list[1].Name != YankName {
		t.Fatalf("list = %v, %v", list, err)
	}
	// the file is directly usable by setfacl -M (comments are ignored)
	if _, err := exec.LookPath(SetfaclCmd); err == nil {
		d := filepath.Join(nfs4TempDir(t), "d")
		if err := os.Mkdir(d, 0755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(SetfaclCmd, "-b", "-M", p, d).CombinedOutput(); err != nil {
			t.Fatalf("setfacl -M template: %v %s", err, out)
		}
		if got := loadACL(t, d); !got.Equal(a) {
			t.Fatalf("setfacl -M gave %s, want %s", got, a)
		}
	}
	// bad names
	for _, bad := range []string{"", "../x", "a/b", ".hidden", "sp ace"} {
		if _, err := TemplatePath(bad); err == nil {
			t.Errorf("TemplatePath(%q) accepted", bad)
		}
	}
	if _, err := LoadTemplate("nope"); err == nil || !strings.Contains(err.Error(), "no template") {
		t.Errorf("missing template: %v", err)
	}
	if err := DeleteTemplate("web-project"); err != nil {
		t.Fatal(err)
	}
	if list, _ := ListTemplates(); len(list) != 1 {
		t.Fatalf("after delete: %d templates", len(list))
	}
	if _, err := SaveTemplate("x", nil, nil); err == nil {
		t.Error("empty ACL saved")
	}
}

func TestStateDir(t *testing.T) {
	t.Setenv("FACL_STATE_DIR", "")
	t.Setenv("XDG_STATE_HOME", "/x/state")
	if d, _ := StateDir(); d != "/x/state/facl" {
		t.Fatalf("XDG: %s", d)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/home/h")
	if d, _ := StateDir(); d != "/home/h/.local/state/facl" {
		t.Fatalf("default: %s", d)
	}
	t.Setenv("FACL_STATE_DIR", "/override")
	if d, _ := StateDir(); d != "/override" {
		t.Fatalf("override: %s", d)
	}
}
