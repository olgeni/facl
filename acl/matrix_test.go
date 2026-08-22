package acl

// Matrix tests: every aclinherit × aclmode combination, each on a throwaway
// child dataset of $FACL_TEST_POOL. They need zfs create/mount/destroy on
// that dataset: run as root, or as a user with delegated permissions
// (zfs allow -u USER create,mount,destroy,aclinherit,aclmode,mountpoint DS)
// and vfs.usermount=1.
//
//	FACL_TEST_POOL=rpool/test go test -run Matrix ./acl
//
// TestMatrixUFS runs the same comparisons on a UFS file system mounted with
// nfsv4acls, named in $FACL_TEST_UFS (a writable directory on it), e.g.
//
//	mdconfig -a -t swap -s 256m            # -> md0
//	newfs -U /dev/md0 && tunefs -N enable /dev/md0
//	mount /dev/md0 /mnt/facl-ufs && chown $USER /mnt/facl-ufs
//	FACL_TEST_UFS=/mnt/facl-ufs go test -run Matrix ./acl
//
// TestMatrixNFS runs them on an NFSv4 client mount named in $FACL_TEST_NFS;
// $FACL_TEST_NFS_FS (a -fs value) says what the server is, default the
// assumed ZFS defaults. A loopback export of a ZFS dataset is enough (see
// the README).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var matrixInherits = []string{"restricted", "passthrough", "passthrough-x", "noallow", "discard"}
var matrixACLModes = []string{"discard", "groupmask", "passthrough", "restricted"}

// matrixDataset creates (and destroys at cleanup) a child dataset with the
// given aclinherit/aclmode, mounted on a fresh temp dir; returns the mount
// point.
func matrixDataset(t *testing.T, parent, inherit, aclmode string) string {
	t.Helper()
	mp := filepath.Join(t.TempDir(), "mnt")
	if err := os.Mkdir(mp, 0755); err != nil {
		t.Fatal(err)
	}
	ds := fmt.Sprintf("%s/facl-%d-%s-%s", parent, os.Getpid(), inherit, aclmode)
	out, err := exec.Command(ZFSCmd, "create",
		"-o", "aclinherit="+inherit, "-o", "aclmode="+aclmode,
		"-o", "mountpoint="+mp, ds).CombinedOutput()
	if err != nil {
		exec.Command(ZFSCmd, "destroy", "-f", ds).Run()
		t.Fatalf("zfs create %s: %v\n%s", ds, err, out)
	}
	t.Cleanup(func() {
		// deny entries / odd modes would make the files unremovable,
		// but destroying the dataset does not care
		if out, err := exec.Command(ZFSCmd, "destroy", "-f", ds).CombinedOutput(); err != nil {
			t.Errorf("zfs destroy %s: %v\n%s", ds, err, out)
		}
	})
	if strings.Contains(string(out), "not mounted") {
		t.Fatalf("zfs create %s: %s", ds, strings.TrimSpace(string(out)))
	}
	if ok, err := IsNFSv4(mp); err != nil || !ok {
		t.Fatalf("%s: not NFSv4 (err=%v)", mp, err)
	}
	return mp
}

func TestMatrixZFS(t *testing.T) {
	pool := os.Getenv("FACL_TEST_POOL")
	if pool == "" {
		t.Skip("set FACL_TEST_POOL=<dataset> (needs zfs create/mount/destroy rights) to run")
	}
	if _, err := exec.LookPath(ZFSCmd); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath(SetfaclCmd); err != nil {
		t.Skip(err)
	}
	for _, inh := range matrixInherits {
		for _, am := range matrixACLModes {
			t.Run(inh+"/"+am, func(t *testing.T) {
				mp := matrixDataset(t, pool, inh, am)
				props := DetectProps(mp)
				want := FSProps{ZFS: true}
				var err error
				if want.Inherit, err = ParseInheritMode(inh); err != nil {
					t.Fatal(err)
				}
				if want.Mode, err = ParseACLMode(am); err != nil {
					t.Fatal(err)
				}
				if props != want {
					t.Fatalf("DetectProps: %v, want %v", props, want)
				}
				t.Run("inherit", func(t *testing.T) {
					root := filepath.Join(mp, "inherit")
					if err := os.Mkdir(root, 0755); err != nil {
						t.Fatal(err)
					}
					checkInheritMatchesKernel(t, root, props)
				})
				t.Run("chmod", func(t *testing.T) {
					dir := filepath.Join(mp, "chmod")
					if err := os.Mkdir(dir, 0755); err != nil {
						t.Fatal(err)
					}
					checkChmodMatchesKernel(t, dir, props)
				})
			})
		}
	}
}

func TestMatrixUFS(t *testing.T) {
	base := os.Getenv("FACL_TEST_UFS")
	if base == "" {
		t.Skip("set FACL_TEST_UFS=<dir on a UFS file system mounted with nfsv4acls> to run")
	}
	if _, err := exec.LookPath(SetfaclCmd); err != nil {
		t.Skip(err)
	}
	if ok, err := IsNFSv4(base); err != nil || !ok {
		t.Fatalf("%s: not an NFSv4 ACL file system (err=%v)", base, err)
	}
	props := DetectProps(base)
	if props != UFS {
		t.Fatalf("%s: DetectProps %v, want %v", base, props, UFS)
	}
	dir, err := os.MkdirTemp(base, "facl-matrix-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command(SetfaclCmd, "-R", "-b", dir).Run()
		exec.Command("chmod", "-R", "u+rwX", dir).Run()
		os.RemoveAll(dir)
	})
	sub := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Run("inherit", func(t *testing.T) { checkInheritMatchesKernel(t, sub("inherit"), props) })
	t.Run("chmod", func(t *testing.T) { checkChmodMatchesKernel(t, sub("chmod"), props) })
	t.Run("mode", func(t *testing.T) { checkDerivedModeMatchesStat(t, sub("mode"), props) })
}

func TestMatrixNFS(t *testing.T) {
	base := os.Getenv("FACL_TEST_NFS")
	if base == "" {
		t.Skip("set FACL_TEST_NFS=<dir on an NFSv4 client mount> (and FACL_TEST_NFS_FS=zfs:...|ufs for the server's semantics) to run")
	}
	if _, err := exec.LookPath(SetfaclCmd); err != nil {
		t.Skip(err)
	}
	if ok, err := IsNFSv4(base); err != nil || !ok {
		t.Fatalf("%s: not an NFSv4 ACL file system (err=%v)", base, err)
	}
	var override *FSProps
	if spec := os.Getenv("FACL_TEST_NFS_FS"); spec != "" {
		p, err := ParseFSProps(spec)
		if err != nil {
			t.Fatal(err)
		}
		override = &p
	}
	props := ResolveProps(base, override)
	if !props.NFS {
		t.Fatalf("%s: DetectProps %v, not an NFS client mount", base, props)
	}
	t.Logf("%s", props)
	dir, err := os.MkdirTemp(base, "facl-matrix-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command(SetfaclCmd, "-R", "-b", dir).Run()
		exec.Command("chmod", "-R", "u+rwX", dir).Run()
		os.RemoveAll(dir)
	})
	sub := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Run("inherit", func(t *testing.T) { checkInheritMatchesKernel(t, sub("inherit"), props) })
	t.Run("chmod", func(t *testing.T) { checkChmodMatchesKernel(t, sub("chmod"), props) })
	t.Run("mode", func(t *testing.T) { checkDerivedModeMatchesStat(t, sub("mode"), props) })
}
