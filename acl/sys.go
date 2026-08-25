package acl

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Command names; overridable for tests.
var (
	GetfaclCmd = "getfacl"
	SetfaclCmd = "setfacl"
)

const pcACLNFS4 = 64 // _PC_ACL_NFS4 from <sys/unistd.h>

// IsNFSv4 reports whether the file system holding path supports NFSv4 ACLs.
func IsNFSv4(path string) (bool, error) {
	v, err := unix.Pathconf(path, pcACLNFS4)
	if err != nil {
		if errors.Is(err, unix.EINVAL) {
			return false, nil
		}
		return false, err
	}
	return v > 0, nil
}

// Load reads the ACL, ownership and mode of one path (following symlinks).
func Load(path string) (*FileInfo, error) {
	infos, err := LoadMany([]string{path})
	if err != nil {
		return nil, err
	}
	if len(infos) != 1 {
		return nil, fmt.Errorf("getfacl %s: unexpected output", path)
	}
	fi := infos[0]
	fi.Path = path
	return &fi, nil
}

// LoadMany reads the ACLs of several paths with a single getfacl invocation
// (paths are passed on stdin). Results are returned in input order.
func LoadMany(paths []string) ([]FileInfo, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	for _, p := range paths {
		if strings.ContainsRune(p, '\n') {
			return nil, fmt.Errorf("%q: path contains a newline", p)
		}
	}
	cmd := exec.Command(GetfaclCmd, "-i", "-")
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("getfacl: %s", msg)
	}
	infos, err := ParseGetfacl(stdout.String())
	if err != nil {
		return nil, err
	}
	if len(infos) != len(paths) {
		return nil, fmt.Errorf("getfacl: expected %d ACLs, got %d", len(paths), len(infos))
	}
	for i := range infos {
		infos[i].Path = paths[i]
		st, err := os.Stat(paths[i])
		if err != nil {
			return nil, err
		}
		infos[i].Mode = st.Mode()
		infos[i].IsDir = st.IsDir()
		infos[i].UID, infos[i].GID = -1, -1
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			infos[i].UID, infos[i].GID = int(sys.Uid), int(sys.Gid)
		}
	}
	return infos, nil
}

// RunSetfacl runs setfacl with the given arguments on the given files
// (passed on stdin). Returns setfacl's stderr as the error message.
func RunSetfacl(args []string, files []string) error {
	if len(files) == 0 || len(args) == 0 {
		return nil
	}
	full := append(append([]string{}, args...), "-")
	cmd := exec.Command(SetfaclCmd, full...)
	cmd.Stdin = strings.NewReader(strings.Join(files, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// IsZFS reports whether path lives on a ZFS file system.
func IsZFS(path string) bool { return fsType(path) == "zfs" }

// fsType returns the statfs(2) fstypename of the file system holding path
// ("zfs", "ufs", "nfs", ...), "" if it cannot be told.
func fsType(path string) string {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return ""
	}
	n := 0
	for n < len(st.Fstypename) && st.Fstypename[n] != 0 {
		n++
	}
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		b[i] = byte(st.Fstypename[i])
	}
	return string(b)
}

// OwnerImplied returns the permissions the kernel grants the owner of path
// implicitly (see EffectiveAccess).
func OwnerImplied(path string) Perm {
	if IsZFS(path) {
		return OwnerImpliedZFS
	}
	return OwnerImpliedGeneric
}

// ResolveProps is DetectProps with an optional override (the -fs option):
// the override's semantics replace the detected ones, the NFS flag stays
// what detection found (the wire restrictions hold whatever the server).
func ResolveProps(path string, override *FSProps) FSProps {
	d := DetectProps(path)
	if override == nil {
		return d
	}
	o := *override
	o.NFS, o.Assumed = d.NFS, false
	return o
}

// ZFSCmd is the zfs(8) command used to read dataset properties.
var ZFSCmd = "zfs"

// DetectProps finds out how the file system holding path inherits ACLs:
// the dataset's aclinherit/aclmode properties on ZFS (ZFS defaults if
// zfs(8) cannot be asked), NFSDefaults on an NFS client mount (the server
// decides and cannot be asked; see ResolveProps for the override), UFS
// semantics elsewhere.
func DetectProps(path string) FSProps {
	switch fsType(path) {
	case "nfs":
		return NFSDefaults
	case "zfs":
	default:
		return UFS
	}
	p := ZFSDefaults
	// zfs(8) takes an argument for a mount point only when it contains a
	// slash: "." or "dir" is read as a dataset name ("self reference" /
	// "dataset does not exist") and the lookup would silently fall back
	// to the defaults.
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	out, err := exec.Command(ZFSCmd, "get", "-H", "-o", "property,value", "aclinherit,aclmode", path).Output()
	if err != nil {
		return p
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "aclinherit":
			if m, err := ParseInheritMode(f[1]); err == nil {
				p.Inherit = m
			}
		case "aclmode":
			if m, err := ParseACLMode(f[1]); err == nil {
				p.Mode = m
			}
		}
	}
	return p
}
