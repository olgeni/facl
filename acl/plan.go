package acl

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Scope selects how far an ACL change on a directory reaches.
type Scope int

const (
	// ScopeThisOnly changes only the selected file or directory.
	ScopeThisOnly Scope = iota
	// ScopePropagate also rewrites the inherited (I-flagged) entries of
	// every descendant from the new ACL, leaving their explicit entries
	// alone. This is what Windows does when you click OK with inheritance
	// enabled on the children.
	ScopePropagate
	// ScopeReplace rewrites every descendant's ACL as "entries inherited
	// from the new ACL" + "trivial entries from the descendant's mode"
	// (i.e. what ZFS would give a freshly created child). Explicit entries
	// on descendants are dropped. This is the Windows "Replace all child
	// object permission entries with inheritable permission entries from
	// this object" checkbox.
	ScopeReplace
)

func (s Scope) String() string {
	switch s {
	case ScopeThisOnly:
		return "this object only"
	case ScopePropagate:
		return "propagate inheritable entries to children"
	case ScopeReplace:
		return "replace all child permission entries"
	}
	return "?"
}

// Step is the change planned for one path.
type Step struct {
	Path string
	Old  ACL
	New  ACL
	Edit Edit
}

// Args returns the setfacl arguments for the step (empty if no change).
func (s Step) Args() []string { return s.Edit.Args() }

// Plan is the full set of per-path changes for an apply operation.
type Plan struct {
	Props   FSProps // inheritance semantics used for descendants
	Steps   []Step
	Skipped []string // symlinks etc. that were not touched
	Errors  []error  // non-fatal problems encountered while reading
}

// Changed returns the steps that actually modify something.
func (p *Plan) Changed() []Step {
	var out []Step
	for _, s := range p.Steps {
		if !s.Edit.Empty() {
			out = append(out, s)
		}
	}
	return out
}

// Group is a set of paths sharing identical setfacl arguments.
type Group struct {
	Args  []string
	Files []string
}

// Groups batches the changed steps by identical arguments, preserving first
// appearance order, so that each batch can be applied with one setfacl run.
func (p *Plan) Groups() []Group {
	var groups []Group
	index := map[string]int{}
	for _, s := range p.Changed() {
		args := s.Args()
		key := fmt.Sprintf("%q", args)
		if i, ok := index[key]; ok {
			groups[i].Files = append(groups[i].Files, s.Path)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, Group{Args: args, Files: []string{s.Path}})
	}
	return groups
}

// BuildPlan computes the steps needed to set newACL on root (and, depending
// on scope, on its descendants, using the inheritance semantics in props).
// The walk does not follow symbolic links; symlinks found inside the tree
// are listed in Plan.Skipped.
func BuildPlan(root *FileInfo, newACL ACL, scope Scope, props FSProps) (*Plan, error) {
	if err := newACL.Validate(root.IsDir); err != nil {
		return nil, err
	}
	p := &Plan{Props: props}
	p.Steps = append(p.Steps, Step{Path: root.Path, Old: root.ACL, New: newACL, Edit: Diff(root.ACL, newACL)})
	if scope == ScopeThisOnly || !root.IsDir {
		return p, nil
	}
	p.walk(root.Path, newACL, scope)
	return p, nil
}

func (p *Plan) walk(dir string, dirACL ACL, scope Scope) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		p.Errors = append(p.Errors, err)
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var paths []string
	for _, de := range entries {
		full := filepath.Join(dir, de.Name())
		if de.Type()&os.ModeSymlink != 0 {
			p.Skipped = append(p.Skipped, full)
			continue
		}
		paths = append(paths, full)
	}
	infos, err := LoadMany(paths)
	if err != nil {
		p.Errors = append(p.Errors, fmt.Errorf("%s: %w", dir, err))
		return
	}
	for _, fi := range infos {
		var final ACL
		switch scope {
		case ScopePropagate:
			inherited, _ := InheritEntries(dirACL, fi.IsDir, fi.Mode, p.Props)
			_, explicit := SplitInherited(fi.ACL)
			final = append(inherited, explicit...)
		case ScopeReplace:
			final = NewChildACL(dirACL, fi.IsDir, fi.Mode, p.Props)
		}
		if len(final) == 0 {
			// cannot set an empty ACL; fall back to the trivial one
			final = TrivialFromMode(fi.Mode)
		}
		p.Steps = append(p.Steps, Step{Path: fi.Path, Old: fi.ACL, New: final, Edit: Diff(fi.ACL, final)})
		if fi.IsDir {
			p.walk(fi.Path, final, scope)
		}
	}
}

// Execute applies the plan, one setfacl run per group. progress (optional)
// is called after each group with the number of files done so far.
func (p *Plan) Execute(progress func(done, total int)) []error {
	groups := p.Groups()
	total := 0
	for _, g := range groups {
		total += len(g.Files)
	}
	var errs []error
	done := 0
	for _, g := range groups {
		if err := RunSetfacl(g.Args, g.Files); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", CommandLine(g.Args, "-"), err))
		}
		done += len(g.Files)
		if progress != nil {
			progress(done, total)
		}
	}
	return errs
}
