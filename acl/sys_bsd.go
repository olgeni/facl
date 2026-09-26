//go:build darwin || dragonfly || freebsd

package acl

import (
	"errors"

	"golang.org/x/sys/unix"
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
