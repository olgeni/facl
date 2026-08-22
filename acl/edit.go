package acl

import (
	"fmt"
	"strconv"
	"strings"
)

// Edits are incremental changes to an ACL, the non-interactive counterpart
// of editing in the TUI: the -add, -remove and -modify options. They are
// applied to each target's own ACL, removals first, then modifications,
// then additions.
type Edits struct {
	// Add: entries inserted at index At (0 = first; the kernel evaluates
	// entries in order and the first match wins, so this is the safe place
	// for a deny).
	Add ACL
	At  int
	// Remove: each item is an entry index, a principal ("user:bob",
	// "group:staff", "owner@", ...: every entry for it goes) or the full
	// text of an entry (exact match). A principal or text that matches
	// nothing is not an error (removing is idempotent); an index out of
	// range is.
	Remove []string
	// Modify: like setfacl -m — each entry replaces the first existing entry
	// with the same principal, type (allow/deny) and inheritance flags,
	// keeping its position; with no such entry it is inserted at At.
	Modify ACL
}

// Empty reports whether there is nothing to do.
func (e Edits) Empty() bool { return len(e.Add) == 0 && len(e.Remove) == 0 && len(e.Modify) == 0 }

// Apply returns a with the edits applied. On a regular file (isDir false)
// the added/modified entries lose their inheritance flags and inherit-only
// ones are dropped, as ForFile does, so one edit can target files and
// directories at once.
func (e Edits) Apply(a ACL, isDir bool) (ACL, error) {
	out := a.Clone()
	if len(e.Remove) > 0 {
		drop := map[int]bool{}
		for _, spec := range e.Remove {
			spec = strings.TrimSpace(spec)
			if i, err := strconv.Atoi(spec); err == nil {
				if i < 0 || i >= len(out) {
					return nil, fmt.Errorf("-remove %d: the ACL has %d entries (0..%d)", i, len(out), len(out)-1)
				}
				drop[i] = true
				continue
			}
			if ent, err := ParseEntry(spec); err == nil && strings.Count(spec, ":") >= 3 {
				Resolve(&ent)
				for i, x := range out {
					if x.Equal(ent) {
						drop[i] = true
					}
				}
				continue
			}
			p, err := PrincipalEntry(spec)
			if err != nil {
				return nil, fmt.Errorf("-remove %q: not an entry index, a principal or an entry", spec)
			}
			for i, x := range out {
				if x.SamePrincipal(p) {
					drop[i] = true
				}
			}
		}
		kept := out[:0]
		for i, x := range out {
			if !drop[i] {
				kept = append(kept, x)
			}
		}
		out = kept
	}
	at := e.At
	if at < 0 || at > len(out) {
		at = len(out)
	}
	for _, m := range adapt(e.Modify, isDir) {
		found := false
		for i, x := range out {
			if x.SamePrincipal(m) && x.Deny == m.Deny && x.Flags&^Inherited == m.Flags&^Inherited {
				out[i] = m
				found = true
				break
			}
		}
		if !found {
			out = insertAt(out, at, m)
			at++
		}
	}
	if adds := adapt(e.Add, isDir); len(adds) > 0 {
		for i, x := range adds {
			out = insertAt(out, at+i, x)
		}
	}
	return out, nil
}

// adapt strips inheritance from entries meant for a regular file.
func adapt(a ACL, isDir bool) ACL {
	if isDir {
		return a
	}
	var out ACL
	for _, x := range a {
		if x.Flags&InheritOnly != 0 {
			continue
		}
		x.Flags &^= InheritMask
		out = append(out, x)
	}
	return out
}

func insertAt(a ACL, i int, x Entry) ACL {
	if i >= len(a) {
		return append(a, x)
	}
	a = append(a, Entry{})
	copy(a[i+1:], a[i:])
	a[i] = x
	return a
}

// PrincipalEntry parses "user:NAME", "group:NAME", "owner@", "group@" or
// "everyone@" into an entry usable with SamePrincipal.
func PrincipalEntry(spec string) (Entry, error) {
	e, err := ParseEntry(spec + ":::allow")
	if err != nil {
		return Entry{}, err
	}
	if e.Tag.HasQualifier() && e.Name == "" && e.ID < 0 {
		return Entry{}, fmt.Errorf("missing name")
	}
	Resolve(&e)
	return e, nil
}
