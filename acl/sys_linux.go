//go:build linux

package acl

import (
	"golang.org/x/sys/unix"
)

// zfsSuperMagic is ZFS_SUPER_MAGIC as reported by statfs(2) on a ZFS mount
// (defined by OpenZFS, not by the kernel VFS, so x/sys/unix has no constant
// for it).
const zfsSuperMagic = 0x2FC12FC1

// IsNFSv4 reports whether the file system holding path supports NFSv4 ACLs.
// Linux has no _PC_ACL_NFS4, and its setfacl(1) does not take NFSv4 entries
// (getfacl(1) shows ZFS ACLs through the POSIX ACL interface), so the answer
// is always no for this tool.
func IsNFSv4(path string) (bool, error) {
	_ = path
	return false, nil
}

// fsType returns a statfs(2)-derived name for the type of the file system
// holding path ("zfs", "nfs", ...), "" if it cannot be told.
func fsType(path string) string {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return ""
	}
	switch st.Type {
	case zfsSuperMagic:
		return "zfs"
	case unix.NFS_SUPER_MAGIC:
		return "nfs"
	}
	return ""
}
