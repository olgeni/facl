package acl

// Inherit computes the entries a newly created child of a directory with
// ACL parent would inherit, following the NFSv4 rules as implemented by
// ZFS (zfs_acl_inherit() with aclinherit=passthrough):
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
//
// Permissions are passed through unchanged (ZFS with aclinherit=restricted,
// the default, would additionally strip write_acl/write_owner from allow
// entries of children it creates itself).
func Inherit(parent ACL, childIsDir bool) ACL {
	var out ACL
	for _, e := range parent {
		fl := e.Flags
		f := fl&FileInherit != 0
		d := fl&DirInherit != 0
		n := fl&NoPropagate != 0
		if !f && !d {
			continue
		}
		if childIsDir {
			if !d && n { // file_inherit only + no_propagate: not usable by a dir
				continue
			}
		} else if !f {
			continue
		}
		ne := e
		switch {
		case !childIsDir || n:
			ne.Flags = Inherited
		case f && !d:
			ne.Flags = fl&^Inherited | InheritOnly | Inherited
		default:
			ne.Flags = fl&^(InheritOnly|Inherited) | Inherited
		}
		out = append(out, ne)
	}
	return out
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
