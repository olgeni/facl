package acl

import "fmt"

// NobodyUID is the uid NFS servers map root to by default (-2 as a uid_t).
const NobodyUID = 65534

// Problem is a change that will probably be refused by the kernel for the
// identity executing the plan.
type Problem struct {
	Path   string
	Reason string
}

func (p Problem) String() string { return fmt.Sprintf("%s: %s", p.Path, p.Reason) }

// Preflight predicts which steps of the plan the identity id (normally the
// current user, see IdentityFor) cannot perform: setting an ACL needs to be
// root, the owner, or to hold write_acl on the current ACL; changing the
// owner needs root; changing the group needs root or to be the owner and a
// member of the new group. ownerImplied is the OwnerImplied set for the
// file system. The check is advisory: the kernel has the last word.
func (p *Plan) Preflight(id Identity, ownerImplied Perm) []Problem {
	var out []Problem
	if id.UID == 0 {
		if !p.Props.NFS {
			return nil
		}
		// through NFS root is not root: the server maps it to nobody
		// unless the export says -maproot=root
		nobody := Identity{Label: "nobody", UID: NobodyUID, GIDs: []int{NobodyUID}}
		const why = "if the NFS server maps root to nobody (the default unless exported with -maproot=root)"
		for _, s := range p.Changed() {
			if s.UID < 0 || s.UID == NobodyUID {
				continue
			}
			if EffectiveAccess(s.Old, s.UID, s.GID, nobody, ownerImplied).Granted()&WriteACL == 0 {
				out = append(out, Problem{s.Path, "setfacl will fail " + why + ": nobody is not the owner and has no write_acl in the current ACL"})
			}
		}
		for _, c := range p.Chowns {
			if (c.UID >= 0 && c.UID != c.OldUID) || (c.GID >= 0 && c.GID != c.OldGID) {
				out = append(out, Problem{c.Path, "changing the ownership will fail " + why})
			}
		}
		return out
	}
	for _, s := range p.Changed() {
		if s.UID < 0 {
			continue // unknown owner: cannot tell
		}
		if s.UID == id.UID {
			continue
		}
		res := EffectiveAccess(s.Old, s.UID, s.GID, id, ownerImplied)
		if res.Granted()&WriteACL == 0 {
			out = append(out, Problem{s.Path, "setfacl will probably fail: not the owner and no write_acl in the current ACL"})
		}
	}
	for _, c := range p.Chowns {
		switch {
		case c.UID >= 0 && c.UID != c.OldUID:
			out = append(out, Problem{c.Path, "changing the owner requires root"})
		case c.GID >= 0 && c.GID != c.OldGID && c.OldUID != id.UID:
			out = append(out, Problem{c.Path, "changing the group requires root or being the owner"})
		case c.GID >= 0 && c.GID != c.OldGID && !id.InGroup(c.GID):
			out = append(out, Problem{c.Path, fmt.Sprintf("changing the group requires membership in gid %d (or root)", c.GID)})
		}
	}
	return out
}
