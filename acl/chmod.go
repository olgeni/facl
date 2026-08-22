package acl

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// IsTrivial reports whether the ACL is "trivial" in the ZFS sense
// (ace_trivial_common()): only owner@/group@/everyone@ entries, no
// inheritance flags, no deny of read_acl/read_attributes, no
// delete/delete_child, and write_owner/write_acl/write_attributes/write_xattr
// allowed to nobody but owner@. A trivial ACL is one that a plain mode
// fully describes; ZFS keeps this as the ZFS_ACL_TRIVIAL flag.
func IsTrivial(a ACL) bool {
	for _, e := range a {
		if e.Tag.HasQualifier() {
			return false
		}
		if e.Flags&InheritMask != 0 {
			return false
		}
		if e.Deny && e.Perms&(ReadACL|ReadAttributes) != 0 {
			return false
		}
		if e.Perms&(Delete|DeleteChild) != 0 {
			return false
		}
		if !e.Deny && e.Tag != TagOwner && e.Perms&(WriteOwner|WriteACL|WriteAttributes|WriteXattr) != 0 {
			return false
		}
	}
	return true
}

// ModeFromACL computes the permission bits the kernel derives from an ACL
// (zfs_mode_compute() on ZFS, acl_nfs4_sync_mode_from_acl() on UFS): for
// each of the nine mode bits the first non-inherit-only entry that mentions
// the bit for the owner, the owning group or everyone decides. On ZFS a
// user entry for the file's uid counts as owner@ and a group entry for the
// file's gid as group@ (pass fileUID/fileGID; -1 disables the matching,
// which is what UFS does — see DerivedMode).
func ModeFromACL(a ACL, fileUID, fileGID int) fs.FileMode {
	const (
		rU, wU, xU = 0400, 0200, 0100
		rG, wG, xG = 0040, 0020, 0010
		rO, wO, xO = 0004, 0002, 0001
	)
	var mode, seen uint32
	set := func(bit uint32, allow bool) {
		if seen&bit == 0 {
			seen |= bit
			if allow {
				mode |= bit
			}
		}
	}
	for _, e := range a {
		if e.Flags&InheritOnly != 0 {
			continue
		}
		allow := !e.Deny
		r, w, x := e.Perms&ReadData != 0, e.Perms&WriteData != 0, e.Perms&Execute != 0
		switch {
		case e.Tag == TagOwner || (e.Tag == TagUser && fileUID >= 0 && entryID(e) == fileUID):
			if r {
				set(rU, allow)
			}
			if w {
				set(wU, allow)
			}
			if x {
				set(xU, allow)
			}
		case e.Tag == TagGroupObj || (e.Tag == TagGroup && fileGID >= 0 && entryID(e) == fileGID):
			if r {
				set(rG, allow)
			}
			if w {
				set(wG, allow)
			}
			if x {
				set(xG, allow)
			}
		case e.Tag == TagEveryone:
			if r {
				set(rU, allow)
				set(rG, allow)
				set(rO, allow)
			}
			if w {
				set(wU, allow)
				set(wG, allow)
				set(wO, allow)
			}
			if x {
				set(xU, allow)
				set(xG, allow)
				set(xO, allow)
			}
		}
	}
	return fs.FileMode(mode)
}

// DerivedMode is ModeFromACL under the file system semantics in props: ZFS
// lets user:/group: entries for the file's own uid/gid stand in for
// owner@/group@, UFS (acl_nfs4_sync_mode_from_acl) only looks at the
// owner@/group@/everyone@ entries.
func DerivedMode(a ACL, fileUID, fileGID int, props FSProps) fs.FileMode {
	if !props.ZFS {
		fileUID, fileGID = -1, -1
	}
	return ModeFromACL(a, fileUID, fileGID)
}

// Chmod returns the ACL the kernel leaves behind after chmod(2) to mode on
// an object (isDir) whose ACL is a, under the file system semantics in
// props:
//
//   - ZFS aclmode=discard (the default) and UFS: the ACL is replaced by the
//     trivial ACL for mode — every user:/group: entry is lost;
//   - aclmode=groupmask / passthrough (zfs_acl_chmod() with split): the
//     owner@/group@/everyone@ entries are regenerated from mode (inheritable
//     ones on a directory are preserved as inherit-only copies), other
//     entries are kept — groupmask additionally limits allow entries to the
//     group bits of the new mode;
//   - aclmode=restricted: chmod fails (EPERM) unless the ACL is trivial.
func Chmod(a ACL, mode fs.FileMode, isDir bool, props FSProps) (ACL, error) {
	if !props.ZFS || props.Mode == ACLModeDiscard {
		return TrivialFromMode(mode), nil
	}
	if props.Mode == ACLModeRestricted && !IsTrivial(a) {
		return nil, fmt.Errorf("aclmode=restricted: chmod is not permitted on a non-trivial ACL (EPERM); change the ACL instead")
	}
	tv := computeTrivial(mode)
	out := append(ACL{}, tv.head...)
	for _, e := range a {
		if !e.Tag.HasQualifier() {
			if !isDir || e.Flags&(FileInherit|DirInherit) == 0 {
				continue // replaced by the new mode entries
			}
			e.Flags |= InheritOnly // preserved for inheritance only
		}
		if e.Flags&InheritOnly == 0 && !e.Deny && props.Mode == ACLModeGroupmask {
			e.Perms &= tv.group
		}
		out = append(out, e)
	}
	return append(out, tv.tail...), nil
}

// ChmodDescribe explains what chmod does to ACLs under props.
func ChmodDescribe(props FSProps) string {
	if !props.ZFS {
		return "chmod replaces the ACL with the trivial ACL for the new mode (non-trivial entries are lost)"
	}
	switch props.Mode {
	case ACLModeDiscard:
		return "aclmode=discard: chmod replaces the ACL with the trivial ACL for the new mode (non-trivial entries are lost)"
	case ACLModeGroupmask:
		return "aclmode=groupmask: chmod regenerates the owner@/group@/everyone@ entries and limits allow entries to the group bits of the new mode"
	case ACLModePassthrough:
		return "aclmode=passthrough: chmod regenerates the owner@/group@/everyone@ entries and keeps the others"
	case ACLModeRestricted:
		return "aclmode=restricted: chmod fails on a non-trivial ACL"
	}
	return ""
}

// ParseMode parses a chmod(1)-style mode: octal ("750", "0750") or
// symbolic ("u+w,go-rwx", "a=rx", "g=u"), applied to cur. Only the nine
// permission bits are handled; X is treated like chmod(1) (execute if isDir
// or any x bit is already set).
func ParseMode(spec string, cur fs.FileMode, isDir bool) (fs.FileMode, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, fmt.Errorf("empty mode")
	}
	if n, err := strconv.ParseUint(spec, 8, 32); err == nil {
		if n > 0777 {
			return 0, fmt.Errorf("mode %s: only permission bits (0..0777) are supported", spec)
		}
		return fs.FileMode(n), nil
	}
	m := uint32(cur.Perm())
	for _, clause := range strings.Split(spec, ",") {
		i := 0
		var who uint32
		for i < len(clause) && strings.ContainsRune("ugoa", rune(clause[i])) {
			switch clause[i] {
			case 'u':
				who |= 0700
			case 'g':
				who |= 0070
			case 'o':
				who |= 0007
			case 'a':
				who |= 0777
			}
			i++
		}
		if who == 0 {
			who = 0777
		}
		if i >= len(clause) || !strings.ContainsRune("+-=", rune(clause[i])) {
			return 0, fmt.Errorf("invalid mode clause %q", clause)
		}
		for i < len(clause) {
			op := clause[i]
			i++
			var bits uint32
			for i < len(clause) && !strings.ContainsRune("+-=", rune(clause[i])) {
				switch clause[i] {
				case 'r':
					bits |= 0444
				case 'w':
					bits |= 0222
				case 'x':
					bits |= 0111
				case 'X':
					if isDir || m&0111 != 0 {
						bits |= 0111
					}
				case 'u':
					bits |= (m & 0700) >> 6 * 0111
				case 'g':
					bits |= (m & 0070) >> 3 * 0111
				case 'o':
					bits |= (m & 0007) * 0111
				default:
					return 0, fmt.Errorf("invalid permission %q in %q", clause[i], clause)
				}
				i++
			}
			switch op {
			case '+':
				m |= bits & who
			case '-':
				m &^= bits & who
			case '=':
				m = m&^who | bits&who
			}
		}
	}
	return fs.FileMode(m), nil
}
