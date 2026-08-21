package acl

import (
	"os/user"
	"testing"
)

func verdicts(r Results) map[byte]Verdict {
	m := map[byte]Verdict{}
	for i, x := range r {
		m[PermTable[i].Short] = x.Verdict
	}
	return m
}

func TestEffectiveAccessFirstMatchWins(t *testing.T) {
	bob := Identity{Label: "user:bob", UID: 1001, GIDs: []int{1001, 0}}
	// deny before allow: r denied, w/x allowed, rest not granted
	r := EffectiveAccess(mustACL(t, "user:1001:r::deny,everyone@:rwx::allow"), 5000, 5000, bob, 0)
	v := verdicts(r)
	if v['r'] != Denied || v['w'] != Allowed || v['x'] != Allowed || v['p'] != NotGranted {
		t.Fatalf("verdicts = %v", v)
	}
	if r[0].Entry != 0 || r[1].Entry != 1 || r[3].Entry != -1 {
		t.Fatalf("deciding entries = %d %d %d", r[0].Entry, r[1].Entry, r[3].Entry)
	}
	// allow before deny: allowed
	v = verdicts(EffectiveAccess(mustACL(t, "everyone@:rwx::allow,user:1001:x::deny"), 5000, 5000, bob, 0))
	if v['x'] != Allowed {
		t.Fatalf("x = %v, want allowed", v['x'])
	}
	if got := EffectiveAccess(mustACL(t, "everyone@:rwx::allow,user:1001:x::deny"), 5000, 5000, bob, 0).Granted(); got != ReadData|WriteData|Execute {
		t.Fatalf("Granted = %s", got.Short())
	}
}

func TestEffectiveAccessPrincipals(t *testing.T) {
	bob := Identity{Label: "user:bob", UID: 1001, GIDs: []int{1001, 0}}
	cases := []struct {
		acl            string
		fileUID, fileG int
		perm           byte
		want           Verdict
	}{
		{"owner@:w::deny,everyone@:w::allow", 1001, 5000, 'w', Denied},      // owner@ matches the owner
		{"owner@:w::deny,everyone@:w::allow", 5000, 5000, 'w', Allowed},     // ...and nobody else
		{"group@:x::allow", 5000, 0, 'x', Allowed},                          // group@ via supplementary group
		{"group@:x::allow", 5000, 7777, 'x', NotGranted},                    // not a member
		{"group:0:w::deny,everyone@:w::allow", 5000, 5000, 'w', Denied},     // group by gid
		{"group:wheel:w::deny,everyone@:w::allow", 5000, 5000, 'w', Denied}, // group by name (resolved)
		{"user:2222:w::deny,everyone@:w::allow", 5000, 5000, 'w', Allowed},  // other user
		{"user:1001:w:fi:allow", 5000, 5000, 'w', NotGranted},               // inherit-only: skipped
		{"user:1001:w:I:allow", 5000, 5000, 'w', Allowed},                   // inherited: effective
	}
	for _, c := range cases {
		v := verdicts(EffectiveAccess(mustACL(t, c.acl), c.fileUID, c.fileG, bob, 0))
		if v[c.perm] != c.want {
			t.Errorf("%s (file %d:%d) %c = %v, want %v", c.acl, c.fileUID, c.fileG, c.perm, v[c.perm], c.want)
		}
	}
	// a bare group identity never matches owner@ or user entries
	wheel := Identity{Label: "group:wheel", UID: -1, GIDs: []int{0}}
	v := verdicts(EffectiveAccess(mustACL(t, "owner@:r::allow,user:1001:w::allow,group:wheel:x::allow"), 1001, 0, wheel, 0))
	if v['r'] != NotGranted || v['w'] != NotGranted || v['x'] != Allowed {
		t.Fatalf("group identity verdicts = %v", v)
	}
}

func TestEffectiveAccessOwnerImpliedAndRoot(t *testing.T) {
	owner := Identity{Label: "user:me", UID: 1001, GIDs: []int{1001}}
	a := mustACL(t, "owner@:cCaA::deny,everyone@:r::allow")
	v := verdicts(EffectiveAccess(a, 1001, 1001, owner, OwnerImpliedZFS))
	if v['c'] != Implied || v['a'] != Implied || v['C'] != Implied || v['A'] != Denied {
		t.Fatalf("ZFS implied verdicts = %v", v)
	}
	v = verdicts(EffectiveAccess(a, 1001, 1001, owner, OwnerImpliedGeneric))
	if v['A'] != Implied {
		t.Fatalf("generic implied A = %v", v['A'])
	}
	v = verdicts(EffectiveAccess(a, 1001, 1001, owner, 0))
	if v['c'] != Denied {
		t.Fatalf("pure ACL c = %v", v['c'])
	}
	// not the owner: nothing implied
	v = verdicts(EffectiveAccess(a, 5000, 5000, owner, OwnerImpliedZFS))
	if v['c'] != NotGranted {
		t.Fatalf("non-owner c = %v", v['c'])
	}
	root := Identity{Label: "user:root", UID: 0, GIDs: []int{0}}
	v = verdicts(EffectiveAccess(mustACL(t, "everyone@:r::deny,everyone@:w::allow"), 5000, 5000, root, OwnerImpliedZFS))
	if v['r'] != Privileged || v['w'] != Allowed || v['x'] != Privileged {
		t.Fatalf("root verdicts = %v", v)
	}
	if !Privileged.Granted() || !Implied.Granted() || Denied.Granted() || NotGranted.Granted() {
		t.Fatal("Verdict.Granted")
	}
}

func TestIdentityFor(t *testing.T) {
	id, err := IdentityFor("user:root")
	if err != nil || id.UID != 0 || !id.InGroup(0) || id.Label != "user:root" {
		t.Fatalf("IdentityFor(user:root) = %+v, %v", id, err)
	}
	if id2, err := IdentityFor("root"); err != nil || id2.UID != 0 {
		t.Fatalf("bare name: %+v %v", id2, err)
	}
	if id3, err := IdentityFor("user:0"); err != nil || id3.UID != 0 {
		t.Fatalf("by uid: %+v %v", id3, err)
	}
	g, err := IdentityFor("group:wheel")
	if err != nil || g.UID != -1 || len(g.GIDs) != 1 || g.GIDs[0] != 0 {
		t.Fatalf("IdentityFor(group:wheel) = %+v, %v", g, err)
	}
	if _, err := IdentityFor("user:no-such-user-xyz"); err == nil {
		t.Fatal("unknown user accepted")
	}
	if _, err := IdentityFor("everyone@"); err == nil {
		t.Fatal("everyone@ accepted as identity")
	}
	// current user must resolve, with its primary group included
	me, err := user.Current()
	if err == nil {
		id, err := IdentityFor("user:" + me.Username)
		if err != nil || !id.InGroup(atoi(me.Gid)) {
			t.Fatalf("current user: %+v %v", id, err)
		}
	}
}
