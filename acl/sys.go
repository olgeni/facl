package acl

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
func IsZFS(path string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return false
	}
	n := 0
	for n < len(st.Fstypename) && st.Fstypename[n] != 0 {
		n++
	}
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		b[i] = byte(st.Fstypename[i])
	}
	return string(b) == "zfs"
}

// OwnerImplied returns the permissions the kernel grants the owner of path
// implicitly (see EffectiveAccess).
func OwnerImplied(path string) Perm {
	if IsZFS(path) {
		return OwnerImpliedZFS
	}
	return OwnerImpliedGeneric
}
