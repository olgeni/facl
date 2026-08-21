package acl

import (
	"fmt"
	"os/user"
	"strconv"
)

// Identity is the subject whose effective access is being evaluated: a
// user (uid + all of its groups) or a bare group (uid -1, one gid).
type Identity struct {
	Label string // e.g. "user:bob", "group:staff"
	UID   int    // -1 when evaluating a bare group
	GIDs  []int
}

// InGroup reports whether the identity is a member of gid.
func (id Identity) InGroup(gid int) bool {
	for _, g := range id.GIDs {
		if g == gid {
			return true
		}
	}
	return false
}

// IdentityFor builds an identity from a principal spec ("user:NAME",
// "user:UID", "group:NAME", "group:GID", or a bare user name).
func IdentityFor(spec string) (Identity, error) {
	e, err := ParsePrincipal(spec)
	if err != nil {
		// allow a bare user name
		if e2, err2 := ParsePrincipal("user:" + spec); err2 == nil {
			e = e2
		} else {
			return Identity{}, err
		}
	}
	switch e.Tag {
	case TagUser:
		u, err := user.LookupId(strconv.Itoa(e.ID))
		if err != nil {
			return Identity{}, fmt.Errorf("user %d: %v", e.ID, err)
		}
		id := Identity{Label: "user:" + u.Username, UID: e.ID}
		if gid, err := strconv.Atoi(u.Gid); err == nil {
			id.GIDs = append(id.GIDs, gid)
		}
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				if gid, err := strconv.Atoi(g); err == nil && !id.InGroup(gid) {
					id.GIDs = append(id.GIDs, gid)
				}
			}
		}
		return id, nil
	case TagGroup:
		label := "group:" + e.Name
		if e.Name == "" {
			label = fmt.Sprintf("group:%d", e.ID)
		}
		return Identity{Label: label, UID: -1, GIDs: []int{e.ID}}, nil
	}
	return Identity{}, fmt.Errorf("effective access can only be computed for a user or a group")
}

// Verdict is the outcome of the access check for one permission bit.
type Verdict int

const (
	// NotGranted: no entry mentions the bit for this identity; NFSv4 denies
	// implicitly.
	NotGranted Verdict = iota
	// Allowed by an allow entry (the first matching entry wins).
	Allowed
	// Denied by a deny entry.
	Denied
	// Implied: granted to the file's owner by the kernel regardless of the
	// ACL (read_acl/read_attributes and, on ZFS, write_acl).
	Implied
	// Privileged: granted to the superuser regardless of the ACL.
	Privileged
)

func (v Verdict) String() string {
	switch v {
	case Allowed:
		return "allowed"
	case Denied:
		return "denied"
	case Implied:
		return "implied (owner)"
	case Privileged:
		return "superuser"
	}
	return "not granted"
}

// Granted reports whether the verdict results in access.
func (v Verdict) Granted() bool { return v == Allowed || v == Implied || v == Privileged }

// Result is the verdict for one permission bit; Entry is the index of the
// deciding ACL entry, or -1.
type Result struct {
	Perm    Perm
	Verdict Verdict
	Entry   int
}

// Results holds one Result per permission bit, in PermTable order.
type Results [NumPerms]Result

// Granted returns the set of permission bits that are effectively granted.
func (r Results) Granted() Perm {
	var p Perm
	for _, x := range r {
		if x.Verdict.Granted() {
			p |= x.Perm
		}
	}
	return p
}

// Permissions the kernel grants to the file owner without consulting the
// ACL: ZFS (zfs_zaccess) strips read_acl/read_attributes before evaluating
// the ACL and lets the owner change the ACL via secpolicy_vnode_setdac;
// the generic NFSv4 code used by UFS (vaccess_acl_nfs4) also implies
// write_attributes.
const (
	OwnerImpliedZFS     Perm = ReadACL | ReadAttributes | WriteACL
	OwnerImpliedGeneric Perm = ReadACL | WriteACL | ReadAttributes | WriteAttributes
)

// EffectiveAccess evaluates a (the ACL of a file owned by fileUID:fileGID)
// for id, bit by bit, the way zfs_zaccess_aces_check()/_acl_denies() do:
// entries are scanned in order, inherit-only entries are skipped, and the
// first entry that matches the identity and mentions the bit decides.
// ownerImplied lists the bits the kernel grants the owner implicitly (use
// OwnerImpliedZFS or OwnerImpliedGeneric; 0 to see the pure ACL result).
// The superuser (uid 0) is granted everything the ACL does not allow via
// privileges.
func EffectiveAccess(a ACL, fileUID, fileGID int, id Identity, ownerImplied Perm) Results {
	var res Results
	for i, pi := range PermTable {
		res[i] = Result{Perm: pi.Perm, Verdict: NotGranted, Entry: -1}
	}
	isOwner := id.UID >= 0 && id.UID == fileUID
	remaining := FullSet
	if isOwner {
		for i := range res {
			if ownerImplied&res[i].Perm != 0 {
				res[i].Verdict = Implied
				remaining &^= res[i].Perm
			}
		}
	}
	for idx, e := range a {
		if remaining == 0 {
			break
		}
		if e.Flags&InheritOnly != 0 {
			continue
		}
		hit := e.Perms & remaining
		if hit == 0 || !entryMatches(e, fileUID, fileGID, id) {
			continue
		}
		for i := range res {
			if hit&res[i].Perm == 0 {
				continue
			}
			res[i].Entry = idx
			if e.Deny {
				res[i].Verdict = Denied
			} else {
				res[i].Verdict = Allowed
			}
		}
		remaining &^= hit
	}
	if id.UID == 0 {
		for i := range res {
			if !res[i].Verdict.Granted() {
				res[i].Verdict = Privileged
			}
		}
	}
	return res
}

// entryMatches reports whether the entry applies to the identity.
func entryMatches(e Entry, fileUID, fileGID int, id Identity) bool {
	switch e.Tag {
	case TagOwner:
		return id.UID >= 0 && id.UID == fileUID
	case TagGroupObj:
		return id.InGroup(fileGID)
	case TagEveryone:
		return true
	case TagUser:
		return id.UID >= 0 && entryID(e) == id.UID
	case TagGroup:
		return id.InGroup(entryID(e))
	}
	return false
}

func entryID(e Entry) int {
	if e.ID < 0 {
		Resolve(&e)
	}
	return e.ID
}

// Describe renders the identity's uid and group memberships, e.g.
// "uid 1001; groups: wheel(0), bob(1001)".
func (id Identity) Describe() string {
	s := ""
	if id.UID >= 0 {
		s = fmt.Sprintf("uid %d; ", id.UID)
	}
	s += "groups: "
	for i, g := range id.GIDs {
		if i > 0 {
			s += ", "
		}
		if gr, err := user.LookupGroupId(strconv.Itoa(g)); err == nil {
			s += fmt.Sprintf("%s(%d)", gr.Name, g)
		} else {
			s += strconv.Itoa(g)
		}
	}
	if len(id.GIDs) == 0 {
		s += "(none)"
	}
	return s
}
