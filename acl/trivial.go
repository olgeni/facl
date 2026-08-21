package acl

import "io/fs"

// trivial holds the pieces of the trivial ACL for a mode as laid out by
// zfs_acl_chmod() / acl_nfs4_compute_inherited_acl_psarc(): head entries
// (owner@/group@ deny entries and the owner@ "allow first" entry) go before
// any inherited entries, tail entries (the three allow entries) after them.
type trivial struct {
	head, tail            ACL
	user, group, everyone Perm
}

func computeTrivial(mode fs.FileMode) trivial {
	const (
		sIRUSR = 0400
		sIWUSR = 0200
		sIXUSR = 0100
		sIRGRP = 0040
		sIWGRP = 0020
		sIXGRP = 0010
		sIROTH = 0004
		sIWOTH = 0002
		sIXOTH = 0001
	)
	m := uint32(mode.Perm())

	base := ReadACL | ReadAttributes | ReadXattr | Synchronize
	userAllow := base | WriteACL | WriteOwner | WriteAttributes | WriteXattr
	groupAllow := base
	everyoneAllow := base

	if m&sIRUSR != 0 {
		userAllow |= ReadData
	}
	if m&sIWUSR != 0 {
		userAllow |= WriteData | AppendData
	}
	if m&sIXUSR != 0 {
		userAllow |= Execute
	}
	if m&sIRGRP != 0 {
		groupAllow |= ReadData
	}
	if m&sIWGRP != 0 {
		groupAllow |= WriteData | AppendData
	}
	if m&sIXGRP != 0 {
		groupAllow |= Execute
	}
	if m&sIROTH != 0 {
		everyoneAllow |= ReadData
	}
	if m&sIWOTH != 0 {
		everyoneAllow |= WriteData | AppendData
	}
	if m&sIXOTH != 0 {
		everyoneAllow |= Execute
	}

	userDeny := (groupAllow | everyoneAllow) &^ userAllow
	groupDeny := everyoneAllow &^ groupAllow
	userAllowFirst := groupDeny &^ userDeny

	t := trivial{user: userAllow, group: groupAllow, everyone: everyoneAllow}
	if userAllowFirst != 0 {
		t.head = append(t.head, Entry{Tag: TagOwner, ID: -1, Perms: userAllowFirst})
	}
	if userDeny != 0 {
		t.head = append(t.head, Entry{Tag: TagOwner, ID: -1, Perms: userDeny, Deny: true})
	}
	if groupDeny != 0 {
		t.head = append(t.head, Entry{Tag: TagGroupObj, ID: -1, Perms: groupDeny, Deny: true})
	}
	t.tail = ACL{
		Entry{Tag: TagOwner, ID: -1, Perms: userAllow},
		Entry{Tag: TagGroupObj, ID: -1, Perms: groupAllow},
		Entry{Tag: TagEveryone, ID: -1, Perms: everyoneAllow},
	}
	return t
}

// TrivialFromMode computes the trivial NFSv4 ACL for a mode exactly like
// the FreeBSD kernel / acl_strip_np(3) do (PSARC/2010/029 flavour, see
// acl_nfs4_compute_inherited_acl_psarc() in sys/kern/subr_acl_nfs4.c and
// zfs_acl_chmod() in ZFS). This is what "setfacl -b" leaves behind.
func TrivialFromMode(mode fs.FileMode) ACL {
	t := computeTrivial(mode)
	return append(append(ACL{}, t.head...), t.tail...)
}
