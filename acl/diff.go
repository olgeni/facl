package acl

import (
	"strconv"
	"strings"
)

// Insertion is a run of entries to insert at a position.
type Insertion struct {
	Pos     int
	Entries ACL
}

// Edit is a minimal edit script turning one ACL into another, expressed as
// setfacl(1) operations: removals by index (to be applied first, in
// descending index order) followed by insertions (ascending positions).
// setfacl evaluates its options in command-line order and writes the ACL
// once, so the whole edit is applied atomically per file.
type Edit struct {
	Removals   []int // descending
	Insertions []Insertion
}

// Empty reports whether the edit is a no-op.
func (e Edit) Empty() bool { return len(e.Removals) == 0 && len(e.Insertions) == 0 }

// Args renders the edit as setfacl arguments, e.g.
// ["-x", "3", "-x", "1", "-a", "0", "owner@:...:allow,group@:...:allow"].
func (e Edit) Args() []string {
	var args []string
	for _, r := range e.Removals {
		args = append(args, "-x", strconv.Itoa(r))
	}
	for _, ins := range e.Insertions {
		args = append(args, "-a", strconv.Itoa(ins.Pos), ins.Entries.String())
	}
	return args
}

// Diff computes a minimal edit script from old to new using a longest
// common subsequence of entries.
func Diff(old, new ACL) Edit {
	n, m := len(old), len(new)
	// lcs[i][j] = LCS length of old[i:] and new[j:]
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if old[i].Equal(new[j]) {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	keptOld := make([]bool, n)
	keptNew := make([]bool, m)
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case old[i].Equal(new[j]):
			keptOld[i], keptNew[j] = true, true
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			i++
		default:
			j++
		}
	}
	var ed Edit
	for i := n - 1; i >= 0; i-- {
		if !keptOld[i] {
			ed.Removals = append(ed.Removals, i)
		}
	}
	for j := 0; j < m; j++ {
		if keptNew[j] {
			continue
		}
		if k := len(ed.Insertions); k > 0 && ed.Insertions[k-1].Pos+len(ed.Insertions[k-1].Entries) == j {
			ed.Insertions[k-1].Entries = append(ed.Insertions[k-1].Entries, new[j])
		} else {
			ed.Insertions = append(ed.Insertions, Insertion{Pos: j, Entries: ACL{new[j]}})
		}
	}
	return ed
}

// Apply applies the edit to an ACL (used to double-check edit scripts).
func (e Edit) Apply(a ACL) ACL {
	out := a.Clone()
	for _, r := range e.Removals {
		out = append(out[:r], out[r+1:]...)
	}
	for _, ins := range e.Insertions {
		tail := append(ACL{}, out[ins.Pos:]...)
		out = append(append(out[:ins.Pos], ins.Entries...), tail...)
	}
	return out
}

// ShellQuote quotes a string for display as a shell word.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./-_", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// CommandLine renders a setfacl invocation for display.
func CommandLine(args []string, files ...string) string {
	parts := []string{"setfacl"}
	for _, a := range args {
		parts = append(parts, ShellQuote(a))
	}
	for _, f := range files {
		parts = append(parts, ShellQuote(f))
	}
	return strings.Join(parts, " ")
}
