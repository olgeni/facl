package acl

// Integration tests: these talk to the real kernel through getfacl(1) and
// setfacl(1). They are skipped unless the test temp dir lives on a file
// system with NFSv4 ACLs (e.g. ZFS on FreeBSD).

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func nfs4TempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ok, err := IsNFSv4(dir)
	if err != nil || !ok {
		t.Skipf("%s is not on an NFSv4 ACL file system (err=%v)", dir, err)
	}
	if _, err := exec.LookPath(SetfaclCmd); err != nil {
		t.Skip("setfacl not found")
	}
	// Make sure deny entries / odd modes left behind by a test do not
	// prevent t.TempDir's cleanup from removing the tree.
	t.Cleanup(func() {
		exec.Command(SetfaclCmd, "-R", "-b", dir).Run()
		exec.Command("chmod", "-R", "u+rwX", dir).Run()
	})
	return dir
}

func setACL(t *testing.T, path string, entries string) {
	t.Helper()
	a := mustACL(t, entries)
	fi, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunSetfacl(Diff(fi.ACL, a).Args(), []string{path}); err != nil {
		t.Fatalf("setfacl %s: %v", path, err)
	}
}

func loadACL(t *testing.T, path string) ACL {
	t.Helper()
	fi, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.ACL
}

func TestIntegrationTrivialMatchesSetfaclB(t *testing.T) {
	dir := nfs4TempDir(t)
	modes := []uint32{0000, 0644, 0755, 0700, 0600, 0666, 0777, 0046, 0457, 0577, 0007, 0060, 0124, 0421, 0751, 0606, 0460, 0040, 0004, 0211, 0321}
	for _, m := range modes {
		for _, isDir := range []bool{false, true} {
			p := filepath.Join(dir, "m")
			os.RemoveAll(p)
			if isDir {
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(p, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, os.FileMode(m)); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(SetfaclCmd, "-b", p).CombinedOutput(); err != nil {
				t.Fatalf("setfacl -b: %v %s", err, out)
			}
			got := loadACL(t, p)
			want := TrivialFromMode(os.FileMode(m))
			if !got.Equal(want) {
				t.Errorf("mode %04o dir=%v:\n got  %s\n want %s", m, isDir, got, want)
			}
			os.Chmod(p, 0700) // so cleanup works
		}
	}
}

func TestIntegrationInheritMatchesKernel(t *testing.T) {
	root := nfs4TempDir(t)
	props := DetectProps(root)
	t.Logf("file system: %s", props)
	checkInheritMatchesKernel(t, root, props)
}

// checkInheritMatchesKernel creates parents with assorted inheritable ACLs
// under root (a file system with properties props), children with assorted
// modes below them, and compares the kernel's result with NewChildACL /
// InheritEntries.
func checkInheritMatchesKernel(t *testing.T, root string, props FSProps) {
	t.Helper()
	parents := []string{
		"user:root:rwxp:fd:allow,group:wheel:r-x:di:allow,everyone@:w:fi:deny",
		"user:root:r:fdn:allow,user:0:w:dn:allow,group:0:x:fn:allow",
		"user:root:r:fdin:allow,group:wheel:r:fdi:deny,everyone@:r:d:allow,everyone@:w:fi:deny",
		"user:root:r:fd:allow,user:root:r:fd:deny",
		"group:daemon:rwxpDd:fdn:deny,user:root:rwxp:fdn:deny",
		// write_acl/write_owner: stripped from inherited allow entries by
		// aclinherit=restricted, kept on deny entries
		"user:root:full_set:fd:allow,group:wheel:rwxpCo:f:allow,group:daemon:Co:fd:deny,user:root:Co:d:allow",
	}
	// children are created with odd modes too, so that the mode entries
	// placed *before* the inherited ones (owner@/group@ deny) are exercised
	childModes := []os.FileMode{0755, 0644, 0046, 0457, 0700, 0060}
	oldMask := syscall.Umask(0)
	defer syscall.Umask(oldMask)
	for i, pa := range parents {
		dir := filepath.Join(root, "p"+string(rune('a'+i)))
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		want := append(mustACL(t, pa), TrivialFromMode(0755)...)
		setACL(t, dir, want.String())
		parent := loadACL(t, dir)
		if !parent.Equal(want) {
			t.Fatalf("parent %d: setfacl gave %s, want %s", i, parent, want)
		}
		for j, cm := range childModes {
			sub := filepath.Join(dir, "sub"+string(rune('0'+j)))
			file := filepath.Join(dir, "file"+string(rune('0'+j)))
			if err := os.Mkdir(sub, cm); err != nil {
				t.Fatal(err)
			}
			if fh, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY, cm); err != nil {
				t.Fatal(err)
			} else {
				fh.Close()
			}
			for _, c := range []struct {
				path  string
				isDir bool
			}{{sub, true}, {file, false}} {
				fi, err := Load(c.path)
				if err != nil {
					t.Fatal(err)
				}
				// the kernel recomputes the mode from the resulting ACL, so
				// use the creation mode, not what stat reports now
				wantACL := NewChildACL(parent, c.isDir, cm, props)
				if !fi.ACL.Equal(wantACL) {
					t.Errorf("parent %d (%s) child dir=%v mode %04o:\n kernel %s\n ours   %s", i, pa, c.isDir, uint32(cm), fi.ACL, wantACL)
				}
				if props.NFS {
					continue // no inherited flag through NFS: nothing to split
				}
				gotInh, _ := SplitInherited(fi.ACL)
				wantInh, _ := InheritEntries(parent, c.isDir, cm, props)
				if !gotInh.Equal(wantInh) {
					t.Errorf("parent %d (%s) child dir=%v inherited part:\n kernel %s\n ours   %s", i, pa, c.isDir, gotInh, wantInh)
				}
			}
			if err := os.Chmod(sub, 0755); err != nil {
				// aclmode=restricted refuses chmod on a non-trivial
				// ACL: give the owner access explicitly instead
				if out, err := exec.Command(SetfaclCmd, "-a", "0", "owner@:full_set::allow", sub).CombinedOutput(); err != nil {
					t.Fatalf("setfacl -a 0 %s: %v\n%s", sub, err, out)
				}
			}
		}
		// grandchild: inheritance chains through the subdir's own ACL
		sub := filepath.Join(dir, "sub0")
		deep := filepath.Join(sub, "deep")
		if err := os.Mkdir(deep, 0755); err != nil {
			t.Fatal(err)
		}
		if got, want := loadACL(t, deep), NewChildACL(loadACL(t, sub), true, 0755|os.ModeDir, props); !got.Equal(want) {
			t.Errorf("parent %d grandchild:\n kernel %s\n ours   %s", i, got, want)
		}
	}
}

func TestIntegrationDetectProps(t *testing.T) {
	dir := nfs4TempDir(t)
	p := DetectProps(dir)
	if p.NFS {
		if p != NFSDefaults {
			t.Fatalf("NFS props %v, want %v", p, NFSDefaults)
		}
		// -fs override keeps the NFS flag, drops Assumed
		if r := ResolveProps(dir, &UFS); r.NFS != true || r.Assumed || r.ZFS {
			t.Fatalf("ResolveProps(nfs, ufs) = %v", r)
		}
		return
	}
	if !p.ZFS {
		if p != UFS {
			t.Fatalf("non-ZFS props %v, want %v", p, UFS)
		}
		return
	}
	if _, ok := inheritNames[p.Inherit]; !ok || p.Inherit == InheritGeneric {
		t.Fatalf("bad inherit mode %v", p.Inherit)
	}
	if _, ok := aclModeNames[p.Mode]; !ok {
		t.Fatalf("bad acl mode %v", p.Mode)
	}
	if np := DetectProps(filepath.Join(dir, "no-such-file")); np.ZFS {
		t.Fatalf("missing path detected as ZFS: %v", np)
	}
	// zfs get reads "." as a dataset name, not a path: DetectProps must
	// pass an absolute path or the properties silently become the defaults.
	t.Chdir(dir)
	if rp := DetectProps("."); rp != p {
		t.Fatalf("DetectProps(\".\") = %v, want %v (absolute path)", rp, p)
	}
}

func TestIntegrationDiffApply(t *testing.T) {
	dir := nfs4TempDir(t)
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0644); err != nil {
		t.Fatal(err)
	}
	props := DetectProps(dir)
	triv := TrivialFromMode(0644).String()
	seq := []string{
		triv,
		"user:root:r::allow," + triv,
		"user:root:r::allow," + triv + ",group:wheel:full_set::deny",
		"group:wheel:full_set::deny,user:root:r::allow," + triv, // reorder
		"user:root:rw::allow",                         // total replacement
		"user:root:rw:I:allow,owner@:full_set::allow", // I flag is settable (not through NFS)
		triv,
	}
	for i, s := range seq {
		// through NFS the I flag and delete_child on a file do not survive
		want := props.Normalize(mustACL(t, s), false)
		curInfo, err := Load(f)
		if err != nil && props.NFS {
			t.Logf("step %d: %v — refused through NFS, skipped", i, err)
			exec.Command("chmod", "644", f).Run() // aclmode=discard: back to a trivial, readable ACL
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		ed := Diff(curInfo.ACL, want)
		if err := RunSetfacl(ed.Args(), []string{f}); err != nil {
			t.Fatalf("step %d (%v): %v", i, ed.Args(), err)
		}
		got, err := Load(f)
		if err != nil && props.NFS {
			// getfacl itself can be refused through NFS (EACCES from its
			// pathconf probe): reset and go on
			t.Logf("step %d (%s): %v — refused through NFS, skipped", i, s, err)
			exec.Command("chmod", "644", f).Run() // aclmode=discard: back to a trivial, readable ACL
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !got.ACL.Equal(want) {
			t.Fatalf("step %d: got %s, want %s", i, got.ACL, want)
		}
	}
	// inheritance flags on a file must be rejected by Validate before we even try
	if err := mustACL(t, "owner@:r:fd:allow").Validate(false); err == nil {
		t.Error("expected validation error")
	}
	// and the kernel agrees
	if err := RunSetfacl([]string{"-a", "0", "owner@:r:fd:allow"}, []string{f}); err == nil {
		t.Error("kernel accepted inheritance flags on a file?!")
	}
}

// buildTree creates root/{a, sub/{b, deep/{c}}, link->a} and returns the paths.
func buildTree(t *testing.T, root string) (a, sub, b, deep, c, link string) {
	t.Helper()
	a = filepath.Join(root, "a")
	sub = filepath.Join(root, "sub")
	b = filepath.Join(sub, "b")
	deep = filepath.Join(sub, "deep")
	c = filepath.Join(deep, "c")
	link = filepath.Join(root, "link")
	for _, d := range []string{sub, deep} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{a, b, c} {
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	return
}

func TestIntegrationPlanPropagate(t *testing.T) {
	tmp := nfs4TempDir(t)
	root := filepath.Join(tmp, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	a, sub, b, deep, c, link := buildTree(t, root)
	_ = link
	// sub has an explicit inheritable entry of its own; a has a stale inherited entry
	setACL(t, sub, "group:wheel:r:f:allow,"+TrivialFromMode(0755).String())
	setACL(t, a, "user:0:w:I:deny,"+TrivialFromMode(0644).String())
	rootInfo, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	props := DetectProps(root)
	newACL := append(mustACL(t, "user:root:rwxp:fd:allow,everyone@:w:fi:deny"), rootInfo.ACL...)
	plan, err := BuildPlan(rootInfo, newACL, ScopePropagate, props)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0] != link {
		t.Errorf("Skipped = %v, want [%s]", plan.Skipped, link)
	}
	if len(plan.Errors) != 0 {
		t.Errorf("Errors = %v", plan.Errors)
	}
	if errs := plan.Execute(nil); len(errs) != 0 {
		t.Fatalf("Execute: %v", errs)
	}
	// every step's prediction must match reality
	for _, s := range plan.Steps {
		if got := loadACL(t, s.Path); !got.Equal(s.New) {
			t.Errorf("%s:\n got  %s\n want %s", s.Path, got, s.New)
		}
	}
	// the link target (a) was reached through its real path only once; symlink untouched
	rootACL := loadACL(t, root)
	inh := func(parent ACL, isDir bool, mode os.FileMode, explicit string) string {
		i, _ := InheritEntries(parent, isDir, mode, props)
		return strings.Join([]string{i.String(), explicit, TrivialFromMode(mode).String()}, ",")
	}
	stale := "" // the stale I entry on a is replaced ...
	if props.NFS {
		stale = "user:root:-w------------:-------:deny" // ... except through NFS, where it lost its I flag and looks explicit
	}
	checks := map[string]string{
		a:    inh(rootACL, false, 0644, stale),
		sub:  inh(rootACL, true, 0755, "group:wheel:r-------------:f------:allow"),
		b:    inh(loadACL(t, sub), false, 0644, ""),
		deep: inh(loadACL(t, sub), true, 0755, ""),
		c:    inh(loadACL(t, deep), false, 0644, ""),
	}
	for p, want := range checks {
		if got := loadACL(t, p).String(); got != strings.ReplaceAll(want, ",,", ",") {
			t.Errorf("%s:\n got  %s\n want %s", p, got, want)
		}
	}
	// b must have inherited group:wheel (from sub's explicit f entry) as well as root's entries
	if !strings.Contains(loadACL(t, b).String(), props.Normalize(mustACL(t, "group:wheel:r:I:allow"), false).String()) {
		t.Errorf("b did not inherit sub's explicit entry: %s", loadACL(t, b))
	}
	// idempotent: a second plan has nothing to do
	rootInfo, _ = Load(root)
	plan2, err := BuildPlan(rootInfo, rootInfo.ACL, ScopePropagate, DetectProps(root))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(plan2.Changed()); n != 0 {
		t.Errorf("second propagate plan has %d changes: %+v", n, plan2.Changed())
	}
}

func TestIntegrationPlanReplace(t *testing.T) {
	tmp := nfs4TempDir(t)
	root := filepath.Join(tmp, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	a, sub, b, deep, c, _ := buildTree(t, root)
	setACL(t, sub, "group:wheel:r:f:allow,"+TrivialFromMode(0755).String())
	setACL(t, a, "user:0:w::deny,"+TrivialFromMode(0644).String())
	os.Chmod(c, 0600)
	rootInfo, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	props := DetectProps(root)
	newACL := append(mustACL(t, "user:root:rwxp:fd:allow"), rootInfo.ACL...)
	plan, err := BuildPlan(rootInfo, newACL, ScopeReplace, props)
	if err != nil {
		t.Fatal(err)
	}
	if errs := plan.Execute(nil); len(errs) != 0 {
		t.Fatalf("Execute: %v", errs)
	}
	for _, s := range plan.Steps {
		if got := loadACL(t, s.Path); !got.Equal(s.New) {
			t.Errorf("%s:\n got  %s\n want %s", s.Path, got, s.New)
		}
	}
	// "user:root:rwxp:fd:allow" inherited under the file system's rules
	// (unchanged on ZFS; UFS strips the write bits and masks by the group
	// mode) followed by the trivial entries for the child's own mode
	inh := func(isDir bool, mode os.FileMode) string {
		i, _ := InheritEntries(mustACL(t, "user:root:rwxp:fd:allow"), isDir, mode, props)
		return i.String() + "," + TrivialFromMode(mode).String()
	}
	checks := map[string]string{
		a:    inh(false, 0644), // explicit deny dropped
		sub:  inh(true, 0755),  // explicit group:wheel dropped
		b:    inh(false, 0644), // group:wheel no longer inherited
		deep: inh(true, 0755),
		c:    inh(false, 0600), // trivial part follows the child's own mode
	}
	for p, want := range checks {
		if got := loadACL(t, p).String(); got != want {
			t.Errorf("%s:\n got  %s\n want %s", p, got, want)
		}
	}

	// Replace with nothing inheritable: children fall back to trivial ACLs
	rootInfo, _ = Load(root)
	plan, err = BuildPlan(rootInfo, TrivialFromMode(0755), ScopeReplace, DetectProps(root))
	if err != nil {
		t.Fatal(err)
	}
	if errs := plan.Execute(nil); len(errs) != 0 {
		t.Fatalf("Execute: %v", errs)
	}
	for p, mode := range map[string]os.FileMode{a: 0644, sub: 0755, b: 0644, deep: 0755, c: 0600} {
		if got := loadACL(t, p); !got.Equal(TrivialFromMode(mode)) {
			t.Errorf("%s: got %s, want trivial %04o", p, got, mode)
		}
	}
}

func TestIntegrationLoadManyAndSpaces(t *testing.T) {
	dir := nfs4TempDir(t)
	p1 := filepath.Join(dir, "with space")
	p2 := filepath.Join(dir, "sub dir")
	if err := os.WriteFile(p1, nil, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p2, 0750); err != nil {
		t.Fatal(err)
	}
	infos, err := LoadMany([]string{p1, p2})
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 2 || infos[0].Path != p1 || infos[1].Path != p2 || !infos[1].IsDir || infos[0].IsDir {
		t.Fatalf("LoadMany: %+v", infos)
	}
	if infos[0].Mode.Perm() != 0640 || !infos[0].ACL.Equal(TrivialFromMode(0640)) {
		t.Errorf("file: %+v", infos[0])
	}
	if infos[1].Owner == "" || infos[1].Group == "" {
		t.Errorf("owner/group not parsed: %+v", infos[1])
	}
	// RunSetfacl with a space in the name
	if err := RunSetfacl([]string{"-a", "0", "user:root:r::allow"}, []string{p1, p2}); err != nil {
		t.Fatal(err)
	}
	if got := loadACL(t, p2); got[0].Principal() != "user:root" {
		t.Errorf("p2: %s", got)
	}
	// error reporting from setfacl
	if err := RunSetfacl([]string{"-x", "99"}, []string{p1}); err == nil {
		t.Error("expected an error for -x 99")
	}
}

// TestIntegrationEffectiveAccessMatchesAccess2 compares EffectiveAccess with
// what access(2) says for the current user on real files.
func TestIntegrationEffectiveAccessMatchesAccess2(t *testing.T) {
	dir := nfs4TempDir(t)
	if os.Getuid() == 0 {
		t.Skip("running as root: access(2) is privileged")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	id, err := IdentityFor("user:" + me.Username)
	if err != nil {
		t.Fatal(err)
	}
	props := DetectProps(dir)
	implied := props.OwnerImplied()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dir, "d")
	if err := os.Mkdir(d, 0755); err != nil {
		t.Fatal(err)
	}
	u := "user:" + me.Username
	shapes := []string{
		u + ":r::deny,everyone@:rwx::allow",
		"group:wheel:w::deny,everyone@:rw::allow",
		"owner@:w::deny,owner@:rwx::allow,everyone@:r::allow",
		"everyone@:r::allow",
		"everyone@:rwx::allow," + u + ":x::deny",
		"group@:rwx::allow",
		"group@:x::deny,everyone@:rwx::allow",
		u + ":rwx::allow",
		"everyone@:x::allow",
	}
	check := func(path string, fi *FileInfo, checkX bool) {
		t.Helper()
		res := EffectiveAccess(fi.ACL, fi.UID, fi.GID, id, implied)
		got := res.Granted()
		probe := func(bit Perm, mode uint32) {
			t.Helper()
			want := unix.Access(path, mode) == nil
			if (got&bit != 0) != want {
				t.Errorf("%s: %s → access(2) %v but EffectiveAccess %v (ACL %s)", path, bit.Short(), want, got&bit != 0, fi.ACL.String())
			}
		}
		probe(ReadData, unix.R_OK)
		probe(WriteData, unix.W_OK)
		if checkX {
			probe(Execute, unix.X_OK)
		}
	}
	for _, s := range shapes {
		for _, path := range []string{f, d} {
			entries := s
			if path == d {
				// an inherit-only entry must be ignored on the directory itself
				entries = u + ":rwx:fi:deny," + s
			}
			if props.NFS {
				// getfacl itself can be refused through NFS for some
				// ACLs (EACCES from its pathconf probe): start every
				// shape from a readable trivial ACL (chmod under the
				// server's aclmode=discard) and skip the unreadable ones
				mode := "644"
				if path == d {
					mode = "755"
				}
				exec.Command("chmod", mode, path).Run()
			}
			cur, err := Load(path)
			if err == nil {
				err = RunSetfacl(Diff(cur.ACL, mustACL(t, entries)).Args(), []string{path})
			}
			if err != nil {
				if props.NFS {
					t.Logf("%s (%s): %v — refused through NFS, skipped", path, entries, err)
					continue
				}
				t.Fatal(err)
			}
			fi, err := Load(path)
			if err != nil {
				if props.NFS {
					t.Logf("%s (%s): %v — refused through NFS, skipped", path, entries, err)
					continue
				}
				t.Fatal(err)
			}
			if !fi.ACL.Equal(mustACL(t, entries)) {
				t.Fatalf("%s: kernel rewrote ACL to %s", path, fi.ACL.String())
			}
			// execute on regular files additionally requires an x bit in the
			// mode, which ZFS derives from the owner@/group@/everyone@ entries;
			// only compare x on the directory.
			check(path, fi, path == d)
		}
	}
}

// TestIntegrationPlanMulti applies one ACL to a directory tree and, at the
// same time, to a file inside it and a file outside it.
func TestIntegrationPlanMulti(t *testing.T) {
	tmp := nfs4TempDir(t)
	props := DetectProps(tmp)
	root := filepath.Join(tmp, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "inside")
	other := filepath.Join(root, "other")
	outside := filepath.Join(tmp, "outside")
	for _, f := range []string{inside, other, outside} {
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	newACL := mustACL(t, "user:root:rwxp:fd:allow,group:wheel:r:fi:deny,"+TrivialFromMode(0755).String())
	var targets []*FileInfo
	for _, p := range []string{root, inside, outside} {
		fi, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, fi)
	}
	calls, last := 0, 0
	plan, err := BuildPlanMultiProgress(targets, newACL, ScopePropagate, props, func(n int, path string) {
		calls++
		if n <= last || path == "" {
			t.Errorf("progress not monotonic: %d after %d (%s)", n, last, path)
		}
		last = n
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls == 0 || last != calls {
		t.Fatalf("progress calls=%d last=%d", calls, last)
	}
	paths := map[string]Step{}
	for _, s := range plan.Steps {
		if _, dup := paths[s.Path]; dup {
			t.Fatalf("path planned twice: %s", s.Path)
		}
		paths[s.Path] = s
	}
	if len(paths) != 4 { // root, inside, other, outside
		t.Fatalf("%d steps, want 4: %v", len(paths), plan.Steps)
	}
	if errs := plan.Execute(nil); len(errs) != 0 {
		t.Fatal(errs)
	}
	// explicit file targets got the ACL adapted for files (inherit-only
	// entry dropped, flags cleared), regardless of the propagate walk
	wantFile := DetectProps(root).Normalize(ForFile(newACL, 0644), false)
	for _, f := range []string{inside, outside} {
		if got := loadACL(t, f); !got.Equal(wantFile) {
			t.Errorf("%s:\n got  %s\n want %s", f, got, wantFile)
		}
	}
	// the non-target file inside got the propagated inherited entries
	inh, _ := InheritEntries(newACL, false, 0644, props)
	_, explicit := SplitInherited(TrivialFromMode(0644))
	wantOther := append(inh, explicit...)
	if got := loadACL(t, other); !got.Equal(wantOther) {
		t.Errorf("other:\n got  %s\n want %s", got, wantOther)
	}
	if got := loadACL(t, root); !got.Equal(newACL) {
		t.Errorf("root: %s", got)
	}
}

// TestIntegrationModeFromACLMatchesStat checks ModeFromACL against the mode
// the kernel derives (zfs_mode_compute) after setfacl.
func TestIntegrationModeFromACLMatchesStat(t *testing.T) {
	dir := nfs4TempDir(t)
	checkDerivedModeMatchesStat(t, dir, DetectProps(dir))
}

// checkDerivedModeMatchesStat sets assorted ACLs on a file in dir and
// compares DerivedMode with the mode the kernel recomputed (stat(2)).
func checkDerivedModeMatchesStat(t *testing.T, dir string, props FSProps) {
	t.Helper()
	if props.NFS {
		t.Skip("NFS: the client's attribute cache makes stat(2) lag behind the server's recomputed mode")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	fi, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	u := "user:" + me.Username
	g := fmt.Sprintf("group:%d", fi.GID)
	shapes := []string{
		TrivialFromMode(0640).String(),
		"everyone@:w::deny,owner@:rwx::allow,group@:rx::allow,everyone@:r::allow",
		"owner@:rwx::allow,everyone@:w::deny,group@:rx::allow,everyone@:r::allow",
		u + ":r::allow," + g + ":x::allow,everyone@:w::allow",
		"user:root:r::allow,group:daemon:x::allow,everyone@:w::allow",
		u + ":w::deny,owner@:rwx::allow,everyone@:rw::allow",
		"everyone@:rwx::allow",
		"everyone@:rwx::deny,owner@:rwx::allow",
	}
	for _, s := range shapes {
		setACL(t, f, s)
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		cur := loadACL(t, f)
		if got, want := DerivedMode(cur, fi.UID, fi.GID, props), st.Mode().Perm(); got != want {
			t.Errorf("%s: DerivedMode %04o, kernel %04o", s, got, want)
		}
	}
}

// TestIntegrationChmodMatchesKernel compares Chmod with a real chmod(2) on
// the test dataset (only its aclmode can be exercised, usually discard).
func TestIntegrationChmodMatchesKernel(t *testing.T) {
	dir := nfs4TempDir(t)
	props := DetectProps(dir)
	t.Logf("%s", props)
	checkChmodMatchesKernel(t, dir, props)
}

// checkChmodMatchesKernel compares Chmod with chmod(2) on files and
// directories created in dir (properties props).
func checkChmodMatchesKernel(t *testing.T, dir string, props FSProps) {
	t.Helper()
	for _, isDir := range []bool{false, true} {
		p := filepath.Join(dir, "x")
		os.RemoveAll(p)
		if isDir {
			if err := os.Mkdir(p, 0755); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, nil, 0644); err != nil {
			t.Fatal(err)
		}
		flags := ""
		if isDir {
			flags = "fd"
		}
		for _, mode := range []os.FileMode{0750, 0600, 0777, 0046} {
			setACL(t, p, "user:root:rwxp:"+flags+":allow,group:wheel:rx::allow,everyone@:w:"+flags+":deny,"+TrivialFromMode(0755).String())
			before := loadACL(t, p)
			want, err := Chmod(before, mode, isDir, props)
			cherr := os.Chmod(p, mode)
			if err != nil {
				if cherr == nil {
					t.Errorf("dir=%v mode %04o: Chmod predicted an error (%v) but chmod succeeded", isDir, mode, err)
				}
				continue
			}
			if cherr != nil {
				t.Fatalf("chmod: %v", cherr)
			}
			if got := loadACL(t, p); !got.Equal(want) {
				t.Errorf("dir=%v mode %04o:\n kernel %s\n ours   %s", isDir, mode, got, want)
			}
		}
		os.Chmod(p, 0755)
	}
}

// TestIntegrationAudit tampers with inherited entries and expects the
// audit to find exactly that, and the propagate plan to fix it.
func TestIntegrationAudit(t *testing.T) {
	tmp := nfs4TempDir(t)
	props := DetectProps(tmp)
	root := filepath.Join(tmp, "root")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	setACL(t, root, "user:root:rwxp:fd:allow,group:daemon:r:f:deny,"+TrivialFromMode(0755).String())
	sub := filepath.Join(root, "sub")
	a := filepath.Join(root, "a")
	b := filepath.Join(sub, "b")
	c := filepath.Join(sub, "c")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{a, b, c} {
		if err := os.WriteFile(f, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("a", filepath.Join(root, "lnk"))
	load := func() *FileInfo {
		fi, err := Load(root)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	// freshly created: clean
	rep, err := Audit(load(), props)
	if props.NFS {
		if err == nil {
			t.Fatal("audit on NFS: expected an error (no inherited flag)")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Clean() || rep.Examined != 4 || len(rep.Skipped) != 1 {
		t.Fatalf("fresh tree: %s (skipped %v, errors %v)", rep.Summary(), rep.Skipped, rep.Errors)
	}
	// tamper: drop an inherited entry on a, add a bogus inherited entry on b,
	// put an explicit entry before the inherited ones on c (ordering only)
	aACL := loadACL(t, a)
	setACL(t, a, aACL[1:].String())
	setACL(t, b, "user:daemon:r:I:allow,"+loadACL(t, b).String())
	setACL(t, c, "user:daemon:r::allow,"+loadACL(t, c).String())
	rep, err = Audit(load(), props)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Drifts) != 3 {
		t.Fatalf("drifts = %d: %s", len(rep.Drifts), rep.Summary())
	}
	byPath := map[string]Drift{}
	for _, d := range rep.Drifts {
		byPath[d.Path] = d
	}
	if d := byPath[a]; d.OrderOnly || len(d.Have) != len(d.Want)-1 {
		t.Errorf("a: %+v", d)
	}
	if d := byPath[b]; d.OrderOnly || len(d.Have) != len(d.Want)+1 {
		t.Errorf("b: %+v", d)
	}
	if d := byPath[c]; !d.OrderOnly {
		t.Errorf("c should be ordering only: %+v", d)
	}
	// fix: the plan restores inheritance, keeps explicit entries
	if errs := rep.Plan.Execute(nil); len(errs) != 0 {
		t.Fatal(errs)
	}
	rep, _ = Audit(load(), props)
	if !rep.Clean() {
		t.Fatalf("after fix: %s", rep.Summary())
	}
	cACL := loadACL(t, c)
	if _, explicit := SplitInherited(cACL); !explicit.Equal(mustACL(t, "user:daemon:r::allow,"+TrivialFromMode(0644).String())) {
		t.Fatalf("c explicit entries after fix: %s", explicit)
	}
	// a file root is refused
	if _, err := Audit(&FileInfo{Path: a}, props); err == nil {
		t.Fatal("audit of a file accepted")
	}
}

// The kernel refuses ACLs that leave chmod(2) no room to split entries:
// MaxEntries is exactly what setfacl can set, one more is ENOSPC.
func TestIntegrationMaxEntriesMatchesKernel(t *testing.T) {
	dir := nfs4TempDir(t)
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0644); err != nil {
		t.Fatal(err)
	}
	entries := func(n int) string {
		parts := make([]string, 0, n)
		for i := 0; i < n; i++ {
			parts = append(parts, fmt.Sprintf("user:%d:r::allow", 10000+i))
		}
		return strings.Join(parts, ",")
	}
	if err := RunSetfacl([]string{"-b", "-a", "0", entries(MaxEntries - 3)}, []string{f}); err != nil {
		t.Fatalf("%d entries should be accepted: %v", MaxEntries, err)
	}
	if got := len(loadACL(t, f)); got != MaxEntries {
		t.Fatalf("got %d entries, want %d", got, MaxEntries)
	}
	err := RunSetfacl([]string{"-b", "-a", "0", entries(MaxEntries - 2)}, []string{f})
	if err == nil || (!strings.Contains(err.Error(), "No space left on device") && !DetectProps(dir).NFS) {
		t.Fatalf("%d entries: err = %v, want ENOSPC", MaxEntries+1, err) // through NFS the server's ENOSPC comes back as EPERM
	}
	if err := (ACL(make([]Entry, MaxEntries+1))).Validate(false); err == nil {
		t.Error("Validate accepted more than MaxEntries")
	}
}
