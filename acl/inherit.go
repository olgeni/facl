package acl

import (
	"fmt"
	"io/fs"
	"strings"
)

// InheritMode mirrors the ZFS "aclinherit" property, plus InheritGeneric
// for the FreeBSD generic NFSv4 code used by UFS.
type InheritMode int

const (
	// InheritRestricted (ZFS default): entries are inherited, but write_acl
	// and write_owner are removed from inherited allow entries.
	InheritRestricted InheritMode = iota
	// InheritPassthrough: entries are inherited unchanged.
	InheritPassthrough
	// InheritPassthroughX: like passthrough, but files get execute only if
	// the creation mode has an x bit.
	InheritPassthroughX
	// InheritNoAllow: only deny entries are inherited.
	InheritNoAllow
	// InheritDiscard: nothing is inherited.
	InheritDiscard
	// InheritGeneric: FreeBSD's acl_nfs4_inherit_entries() (UFS with
	// nfsv4acls): owner@,
	// group@ and everyone@ entries are never inherited; effective inherited
	// allow entries lose write_acl/write_owner/write_attributes/write_xattr
	// and are masked by the group bits of the creation mode.
	InheritGeneric
)

var inheritNames = map[InheritMode]string{
	InheritRestricted:   "restricted",
	InheritPassthrough:  "passthrough",
	InheritPassthroughX: "passthrough-x",
	InheritNoAllow:      "noallow",
	InheritDiscard:      "discard",
	InheritGeneric:      "ufs",
}

func (m InheritMode) String() string {
	if s, ok := inheritNames[m]; ok {
		return s
	}
	return fmt.Sprintf("InheritMode(%d)", int(m))
}

// ParseInheritMode parses a ZFS aclinherit value.
func ParseInheritMode(s string) (InheritMode, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	for m, n := range inheritNames {
		if n == s {
			return m, nil
		}
	}
	return InheritRestricted, fmt.Errorf("unknown aclinherit value %q", s)
}

// ACLMode mirrors the ZFS "aclmode" property. It affects what happens to
// inherited entries when the mode entries are added to a new child
// (groupmask trims inherited allow entries; restricted suppresses the mode
// entries altogether when something was inherited).
type ACLMode int

const (
	ACLModeDiscard ACLMode = iota // ZFS default
	ACLModeGroupmask
	ACLModePassthrough
	ACLModeRestricted
)

var aclModeNames = map[ACLMode]string{
	ACLModeDiscard:     "discard",
	ACLModeGroupmask:   "groupmask",
	ACLModePassthrough: "passthrough",
	ACLModeRestricted:  "restricted",
}

func (m ACLMode) String() string {
	if s, ok := aclModeNames[m]; ok {
		return s
	}
	return fmt.Sprintf("ACLMode(%d)", int(m))
}

// ParseACLMode parses a ZFS aclmode value.
func ParseACLMode(s string) (ACLMode, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	for m, n := range aclModeNames {
		if n == s {
			return m, nil
		}
	}
	return ACLModeDiscard, fmt.Errorf("unknown aclmode value %q", s)
}

// FSProps describes how the file system holding a tree inherits ACLs.
type FSProps struct {
	ZFS     bool // false: UFS / generic NFSv4 semantics
	Inherit InheritMode
	Mode    ACLMode // ZFS only
}

// ZFSDefaults are the ZFS defaults (aclinherit=restricted, aclmode=discard).
var ZFSDefaults = FSProps{ZFS: true, Inherit: InheritRestricted, Mode: ACLModeDiscard}

// Passthrough is pure NFSv4 inheritance (ZFS aclinherit=passthrough): useful
// to see inheritance without any file-system specific stripping.
var Passthrough = FSProps{ZFS: true, Inherit: InheritPassthrough, Mode: ACLModeDiscard}

// UFS is the generic FreeBSD NFSv4 behaviour (UFS mounted with nfsv4acls).
var UFS = FSProps{ZFS: false, Inherit: InheritGeneric}

func (p FSProps) String() string {
	if !p.ZFS {
		return "UFS nfsv4acls (generic NFSv4 inheritance)"
	}
	return fmt.Sprintf("ZFS aclinherit=%s aclmode=%s", p.Inherit, p.Mode)
}

// Describe explains what the inheritance mode does to inherited entries.
func (p FSProps) Describe() string {
	if !p.ZFS {
		return "owner@/group@/everyone@ entries are not inherited; inherited allow entries lose write_acl/write_owner/write_attributes/write_xattr and are limited by the group bits of the creation mode"
	}
	s := ""
	switch p.Inherit {
	case InheritRestricted:
		s = "write_acl and write_owner are removed from inherited allow entries"
	case InheritPassthrough:
		s = "entries are inherited unchanged"
	case InheritPassthroughX:
		s = "entries are inherited unchanged; files get execute only if their creation mode has an x bit"
	case InheritNoAllow:
		s = "only deny entries are inherited"
	case InheritDiscard:
		s = "nothing is inherited"
	}
	switch p.Mode {
	case ACLModeGroupmask:
		if p.Inherit != InheritPassthrough && p.Inherit != InheritPassthroughX {
			s += "; effective inherited allow entries are limited to the group bits of the creation mode (aclmode=groupmask)"
		}
	case ACLModeRestricted:
		s += "; children that inherit anything get no mode entries (aclmode=restricted)"
	}
	return s
}

// InheritEntries computes the entries a newly created child (directory or
// file, with creation mode childMode) inherits from a directory whose ACL
// is parent, following zfs_acl_inherit() for ZFS and
// acl_nfs4_inherit_entries() for UFS. It also reports whether the kernel
// would add the mode ("trivial") entries around them (need_chmod in ZFS;
// always true on UFS). Rules common to both:
//
//   - only entries with file_inherit or dir_inherit are considered;
//   - files inherit entries with file_inherit, with all inheritance flags
//     cleared (the entry becomes effective);
//   - directories inherit entries with dir_inherit, and entries with
//     file_inherit unless they also have no_propagate;
//   - on a directory, no_propagate clears all inheritance flags (the entry
//     becomes effective and stops there); an entry with only file_inherit
//     gets inherit_only (it is carried along for files below but is not
//     effective on the directory itself); otherwise the flags are kept and
//     inherit_only is cleared (effective and still inheritable);
//   - every inherited entry is marked with the "inherited" (I) flag.
func InheritEntries(parent ACL, childIsDir bool, childMode fs.FileMode, props FSProps) (inherited ACL, needChmod bool) {
	needChmod = true
	if !props.ZFS {
		return inheritGeneric(parent, childIsDir, childMode), true
	}
	if props.Inherit == InheritDiscard {
		return nil, true
	}
	passthrough := props.Inherit == InheritPassthrough || props.Inherit == InheritPassthroughX
	trim := props.Mode == ACLModeGroupmask && !passthrough
	tv := computeTrivial(childMode)
	for _, e := range parent {
		fl := e.Flags
		f := fl&FileInherit != 0
		d := fl&DirInherit != 0
		n := fl&NoPropagate != 0
		if !f && !d {
			continue
		}
		if props.Inherit == InheritNoAllow && !e.Deny {
			continue
		}
		if childIsDir {
			if !d && n { // file_inherit only + no_propagate: not usable by a dir
				continue
			}
		} else if !f {
			continue
		}
		if passthrough && !e.Tag.HasQualifier() && (!childIsDir || d) {
			// owner@/group@/everyone@ inheritable: the mode comes from them
			needChmod = false
		}
		ne := e
		if props.Inherit == InheritPassthroughX && !e.Deny && !childIsDir && childMode.Perm()&0111 == 0 {
			ne.Perms &^= Execute
		}
		if props.Inherit == InheritRestricted && !e.Deny {
			ne.Perms &^= WriteACL | WriteOwner
		}
		switch {
		case !childIsDir || n:
			ne.Flags = Inherited
		case f && !d:
			ne.Flags = fl&^Inherited | InheritOnly | Inherited
		default:
			ne.Flags = fl&^(InheritOnly|Inherited) | Inherited
		}
		// zfs_acl_chmod(trim): only effective entries are limited,
		// inherit-only ones are carried along untouched
		if trim && !e.Deny && ne.Flags&InheritOnly == 0 {
			ne.Perms &= tv.group
		}
		inherited = append(inherited, ne)
	}
	if props.Mode == ACLModeRestricted && len(inherited) > 0 {
		needChmod = false
	}
	return inherited, needChmod
}

// inheritGeneric is acl_nfs4_inherit_entries() from sys/kern/subr_acl_nfs4.c.
func inheritGeneric(parent ACL, childIsDir bool, childMode fs.FileMode) ACL {
	var out ACL
	m := childMode.Perm()
	for _, e := range parent {
		if !e.Tag.HasQualifier() {
			continue
		}
		fl := e.Flags
		f := fl&FileInherit != 0
		d := fl&DirInherit != 0
		n := fl&NoPropagate != 0
		if !f && !d {
			continue
		}
		if !childIsDir && !f {
			continue
		}
		if childIsDir && !d && n {
			continue
		}
		ne := e
		ne.Flags = fl&^InheritOnly | Inherited
		if n || !childIsDir {
			ne.Flags &^= NoPropagate | FileInherit | DirInherit | InheritOnly
		}
		if childIsDir && f && !d {
			ne.Flags |= InheritOnly
		}
		if !ne.Deny && ne.Flags&InheritOnly == 0 {
			ne.Perms &^= WriteACL | WriteOwner | WriteXattr | WriteAttributes
			if m&0040 == 0 {
				ne.Perms &^= ReadData
			}
			if m&0020 == 0 {
				ne.Perms &^= WriteData | AppendData
			}
			if m&0010 == 0 {
				ne.Perms &^= Execute
			}
		}
		out = append(out, ne)
	}
	return out
}

// Inherit is InheritEntries with pure NFSv4 (passthrough) semantics.
func Inherit(parent ACL, childIsDir bool) ACL {
	inh, _ := InheritEntries(parent, childIsDir, 0, Passthrough)
	return inh
}

// NewChildACL returns the complete ACL the kernel gives a child created
// with mode childMode inside a directory whose ACL is parent: the inherited
// entries, surrounded by the mode entries in the zfs_acl_chmod() /
// acl_nfs4_compute_inherited_acl_psarc() layout (owner@/group@ deny entries
// first, the three allow entries last) unless ZFS decides the mode comes
// from the inherited entries themselves.
func NewChildACL(parent ACL, childIsDir bool, childMode fs.FileMode, props FSProps) ACL {
	inh, chmod := InheritEntries(parent, childIsDir, childMode, props)
	if !chmod {
		return inh
	}
	tv := computeTrivial(childMode)
	out := append(ACL{}, tv.head...)
	out = append(out, inh...)
	return append(out, tv.tail...)
}

// SplitInherited partitions an ACL into inherited (I flag) and explicit
// entries, preserving relative order.
func SplitInherited(a ACL) (inherited, explicit ACL) {
	for _, e := range a {
		if e.Flags&Inherited != 0 {
			inherited = append(inherited, e)
		} else {
			explicit = append(explicit, e)
		}
	}
	return
}
