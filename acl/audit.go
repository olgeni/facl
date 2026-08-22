package acl

import "fmt"

// Drift describes a descendant whose ACL is not what inheritance from its
// (current) parent ACL would give.
type Drift struct {
	Path      string
	IsDir     bool
	Have      ACL  // current inherited (I) entries
	Want      ACL  // inherited entries propagation would give
	OrderOnly bool // inherited entries are right, only placed after explicit ones
	Step      Step // the propagate step that would fix it
}

// AuditReport is the result of Audit.
type AuditReport struct {
	Root     string
	Examined int // descendants examined
	Drifts   []Drift
	Skipped  []string
	Errors   []error
	Plan     *Plan // the propagate plan that fixes everything
}

// Clean reports whether nothing drifted.
func (r *AuditReport) Clean() bool { return len(r.Drifts) == 0 }

// Summary is a one-line description.
func (r *AuditReport) Summary() string {
	if r.Clean() {
		return fmt.Sprintf("%d descendant(s) examined, all inherited entries are as propagation from %s would give them", r.Examined, r.Root)
	}
	order := 0
	for _, d := range r.Drifts {
		if d.OrderOnly {
			order++
		}
	}
	s := fmt.Sprintf("%d descendant(s) examined, %d drifted", r.Examined, len(r.Drifts))
	if order > 0 {
		s += fmt.Sprintf(" (%d ordering only)", order)
	}
	return s
}

// Audit checks whether every descendant of root carries exactly the
// inherited entries that propagation of root's current ACL (through each
// intermediate directory) would give, i.e. whether the tree has drifted
// from its inheritance. It is BuildPlan(root, root.ACL, ScopePropagate)
// restricted to the descendants: every step that would change something is
// a drift. Explicit (non-I) entries are never considered drift.
func Audit(root *FileInfo, props FSProps) (*AuditReport, error) {
	return AuditProgress(root, props, nil)
}

// AuditProgress is Audit with a progress callback (may be nil).
func AuditProgress(root *FileInfo, props FSProps, progress Progress) (*AuditReport, error) {
	if props.NFS {
		return nil, fmt.Errorf("audit is not possible on an NFS client mount: NFS does not carry the inherited flag, so inherited entries cannot be told from explicit ones (run the audit on the server)")
	}
	if !root.IsDir {
		return nil, fmt.Errorf("%s is not a directory", root.Path)
	}
	p, err := BuildPlanProgress(root, root.ACL, ScopePropagate, props, progress)
	if err != nil {
		return nil, err
	}
	r := &AuditReport{Root: root.Path, Skipped: p.Skipped, Errors: p.Errors, Plan: p}
	for _, s := range p.Steps {
		if s.Path == root.Path {
			continue
		}
		r.Examined++
		if s.Edit.Empty() {
			continue
		}
		have, _ := SplitInherited(s.Old)
		want, _ := SplitInherited(s.New)
		r.Drifts = append(r.Drifts, Drift{
			Path:      s.Path,
			IsDir:     s.IsDir,
			Have:      have,
			Want:      want,
			OrderOnly: have.Equal(want),
			Step:      s,
		})
	}
	return r, nil
}
