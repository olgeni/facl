package acl

import "testing"

func TestPreflight(t *testing.T) {
	bob := Identity{Label: "user:bob", UID: 1001, GIDs: []int{1001, 20}}
	triv := TrivialFromMode(0644)
	mine := Step{Path: "/mine", UID: 1001, GID: 1001, Old: triv, New: triv[1:], Edit: Diff(triv, triv[1:])}
	theirs := Step{Path: "/theirs", UID: 5000, GID: 5000, Old: triv, New: triv[1:], Edit: Diff(triv, triv[1:])}
	withACL := mustACL(t, "user:1001:C::allow,"+triv.String())
	granted := Step{Path: "/granted", UID: 5000, GID: 5000, Old: withACL, New: triv, Edit: Diff(withACL, triv)}
	same := Step{Path: "/same", UID: 5000, GID: 5000, Old: triv, New: triv, Edit: Diff(triv, triv)}
	p := &Plan{Steps: []Step{mine, theirs, granted, same}}
	p.Chowns = []ChownStep{
		{Path: "/mine", UID: 5000, GID: -1, OldUID: 1001, OldGID: 1001},   // owner change: root only
		{Path: "/mine", UID: -1, GID: 20, OldUID: 1001, OldGID: 1001},     // my file, my group: fine
		{Path: "/mine", UID: -1, GID: 999, OldUID: 1001, OldGID: 1001},    // my file, not my group
		{Path: "/theirs", UID: -1, GID: 20, OldUID: 5000, OldGID: 5000},   // not my file
		{Path: "/theirs", UID: -1, GID: 5000, OldUID: 5000, OldGID: 5000}, // no change
	}
	probs := p.Preflight(bob, OwnerImpliedZFS)
	want := map[string]int{"/theirs": 2, "/mine": 2}
	got := map[string]int{}
	for _, pr := range probs {
		got[pr.Path]++
	}
	if len(probs) != 4 || got["/theirs"] != want["/theirs"] || got["/mine"] != want["/mine"] {
		t.Fatalf("problems = %v", probs)
	}
	// root: never a problem
	if probs := p.Preflight(Identity{UID: 0, GIDs: []int{0}}, OwnerImpliedZFS); len(probs) != 0 {
		t.Fatalf("root problems = %v", probs)
	}
	// ... except through NFS, where root is nobody unless -maproot=root:
	// every changed path not owned by nobody and not granting nobody
	// write_acl, and every chown
	nobodys := Step{Path: "/nobodys", UID: NobodyUID, GID: NobodyUID, Old: triv, New: triv[1:], Edit: Diff(triv, triv[1:])}
	open := Step{Path: "/open", UID: 5000, GID: 5000, Old: mustACL(t, "everyone@:C::allow,"+triv.String()), New: triv, Edit: Diff(mustACL(t, "everyone@:C::allow,"+triv.String()), triv)}
	nfs := &Plan{Props: NFSDefaults, Steps: []Step{mine, theirs, granted, same, nobodys, open}, Chowns: p.Chowns}
	probs = nfs.Preflight(Identity{UID: 0, GIDs: []int{0}}, OwnerImpliedZFS)
	got = map[string]int{}
	for _, pr := range probs {
		got[pr.Path]++
	}
	// setfacl: /mine, /theirs, /granted (user:1001 write_acl is not nobody's); chowns: the 4 real changes (3 on /mine, 1 on /theirs)
	if len(probs) != 7 || got["/mine"] != 4 || got["/theirs"] != 2 || got["/granted"] != 1 || got["/nobodys"] != 0 || got["/open"] != 0 {
		t.Fatalf("NFS root problems = %v", probs)
	}
	// unknown owner: cannot tell, no warning
	unk := &Plan{Steps: []Step{{Path: "/x", UID: -1, GID: -1, Old: triv, New: triv[1:], Edit: Diff(triv, triv[1:])}}}
	if probs := unk.Preflight(bob, OwnerImpliedZFS); len(probs) != 0 {
		t.Fatalf("unknown owner problems = %v", probs)
	}
}
