package acl

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	Path     string
	IsDir    bool
	UID, GID int // current owner (for Preflight)
	Old      ACL
	New      ACL
	Edit     Edit
}

// Args returns the setfacl arguments for the step (empty if no change).
func (s Step) Args() []string { return s.Edit.Args() }

// Progress is called while a plan is being built, after each path has been
// examined, with the running count and the path. It runs on the building
// goroutine and must be cheap and safe to call concurrently with the UI.
type Progress func(examined int, path string)

// Plan is the full set of per-path changes for an apply operation.
type Plan struct {
	progress Progress
	examined int

	Props   FSProps     // inheritance semantics used for descendants
	Steps   []Step      // ACL changes
	Chowns  []ChownStep // ownership changes, applied after the ACL changes
	Skipped []string    // symlinks etc. that were not touched
	Errors  []error     // non-fatal problems encountered while reading
}

// Empty reports whether the plan changes nothing at all.
func (p *Plan) Empty() bool { return len(p.Changed()) == 0 && len(p.Chowns) == 0 }

// AddChown adds ownership changes for root (and its descendants when
// recursive) to the plan.
func (p *Plan) AddChown(root *FileInfo, uid, gid int, recursive bool) {
	steps, skipped, errs := BuildChown(root, uid, gid, recursive)
	p.Chowns = append(p.Chowns, steps...)
	for _, s := range skipped {
		dup := false
		for _, x := range p.Skipped {
			dup = dup || x == s
		}
		if !dup {
			p.Skipped = append(p.Skipped, s)
		}
	}
	p.Errors = append(p.Errors, errs...)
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
	return BuildPlanProgress(root, newACL, scope, props, nil)
}

// BuildPlanProgress is BuildPlan with a progress callback (may be nil).
func BuildPlanProgress(root *FileInfo, newACL ACL, scope Scope, props FSProps, progress Progress) (*Plan, error) {
	if err := newACL.Validate(root.IsDir); err != nil {
		return nil, err
	}
	p := &Plan{Props: props, progress: progress}
	p.tick(root.Path)
	newACL = props.Normalize(newACL, root.IsDir)
	p.Steps = append(p.Steps, Step{Path: root.Path, IsDir: root.IsDir, UID: root.UID, GID: root.GID, Old: root.ACL, New: newACL, Edit: Diff(root.ACL, newACL)})
	if scope == ScopeThisOnly || !root.IsDir {
		return p, nil
	}
	p.walk(root.Path, newACL, scope)
	return p, nil
}

// walk plans every descendant of dir, level by level: the children of all
// directories of one level are read with a single getfacl run (one exec per
// tree depth instead of one per directory), which is what makes big trees
// bearable. Steps are therefore in breadth-first order.
func (p *Plan) walk(dir string, dirACL ACL, scope Scope) {
	type node struct {
		dir string
		acl ACL
	}
	level := []node{{dir, dirACL}}
	for len(level) > 0 {
		var paths []string
		var parents []ACL // parallel to paths
		for _, n := range level {
			entries, err := os.ReadDir(n.dir)
			if err != nil {
				p.Errors = append(p.Errors, err)
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, de := range entries {
				full := filepath.Join(n.dir, de.Name())
				if de.Type()&os.ModeSymlink != 0 {
					p.Skipped = append(p.Skipped, full)
					continue
				}
				paths = append(paths, full)
				parents = append(parents, n.acl)
			}
		}
		if len(paths) == 0 {
			return
		}
		infos, parents := p.loadLevel(paths, parents)
		var next []node
		for i, fi := range infos {
			p.tick(fi.Path)
			dirACL := parents[i]
			var final ACL
			switch scope {
			case ScopePropagate:
				inherited, _ := InheritEntries(dirACL, fi.IsDir, fi.Mode, p.Props)
				_, explicit := SplitInherited(fi.ACL)
				if p.Props.NFS {
					// no inherited flag through NFS: entries equal to what
					// the parent propagates are taken to be the inherited
					// part (stale ones cannot be told from explicit entries)
					explicit = withoutEntries(explicit, inherited)
				}
				final = append(inherited, explicit...)
			case ScopeReplace:
				final = NewChildACL(dirACL, fi.IsDir, fi.Mode, p.Props)
			}
			if len(final) == 0 {
				// cannot set an empty ACL; fall back to the trivial one
				final = TrivialFromMode(fi.Mode)
			}
			final = p.Props.Normalize(final, fi.IsDir)
			p.Steps = append(p.Steps, Step{Path: fi.Path, IsDir: fi.IsDir, UID: fi.UID, GID: fi.GID, Old: fi.ACL, New: final, Edit: Diff(fi.ACL, final)})
			if fi.IsDir {
				next = append(next, node{fi.Path, final})
			}
		}
		level = next
	}
}

// withoutEntries removes from a the first entry equal to each entry of b.
func withoutEntries(a, b ACL) ACL {
	out := append(ACL{}, a...)
	for _, e := range b {
		for i, f := range out {
			if f.Equal(e) {
				out = append(out[:i], out[i+1:]...)
				break
			}
		}
	}
	return out
}

// loadLevel reads the ACLs of paths in batches; if a batch fails (getfacl
// stops at the first unreadable path) its paths are retried one by one so a
// single bad path only loses itself. The returned slices are parallel.
func (p *Plan) loadLevel(paths []string, parents []ACL) ([]FileInfo, []ACL) {
	const batch = 2000
	var infos []FileInfo
	var outParents []ACL
	for i := 0; i < len(paths); i += batch {
		j := min(i+batch, len(paths))
		got, err := LoadMany(paths[i:j])
		if err == nil {
			infos = append(infos, got...)
			outParents = append(outParents, parents[i:j]...)
			continue
		}
		for k := i; k < j; k++ {
			one, err := LoadMany(paths[k : k+1])
			if err != nil {
				p.Errors = append(p.Errors, err)
				continue
			}
			infos = append(infos, one...)
			outParents = append(outParents, parents[k])
		}
	}
	return infos, outParents
}

func (p *Plan) tick(path string) {
	p.examined++
	if p.progress != nil {
		p.progress(p.examined, path)
	}
}

// Execute applies the plan: one setfacl run per group, then the ownership
// changes (ACLs first, so that write_acl is not given away before it is
// needed). progress (optional) is called after each group with the number
// of files done so far.
func (p *Plan) Execute(progress func(done, total int)) []error {
	groups := p.Groups()
	total := len(p.Chowns)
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
	if len(p.Chowns) > 0 {
		errs = append(errs, ExecuteChown(p.Chowns)...)
		if progress != nil {
			progress(total, total)
		}
	}
	return errs
}

// ForFile adapts an ACL written for a directory to a regular file: entries
// that are inherit-only (never effective on a file) are dropped and the
// inheritance flags are cleared from the rest; if nothing remains, the
// trivial ACL for mode is used (a file cannot have an empty ACL).
func ForFile(a ACL, mode fs.FileMode) ACL {
	var out ACL
	for _, e := range a {
		if e.Flags&InheritOnly != 0 {
			continue
		}
		e.Flags &^= InheritMask
		out = append(out, e)
	}
	if len(out) == 0 {
		return TrivialFromMode(mode)
	}
	return out
}

// BuildPlanMulti plans the same newACL on several targets (files and/or
// directories). Regular files get ForFile(newACL). Directories are planned
// like BuildPlan with the given scope. When a target lies inside another
// target's tree, the explicit target (and its own subtree plan) wins over
// what the outer walk would have done, so every path is changed exactly
// once.
func BuildPlanMulti(targets []*FileInfo, newACL ACL, scope Scope, props FSProps) (*Plan, error) {
	return BuildPlanMultiProgress(targets, newACL, scope, props, nil)
}

// BuildPlanMultiProgress is BuildPlanMulti with a progress callback (may be
// nil); the count runs across all targets.
func BuildPlanMultiProgress(targets []*FileInfo, newACL ACL, scope Scope, props FSProps, progress Progress) (*Plan, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets")
	}
	anyDir := false
	for _, t := range targets {
		anyDir = anyDir || t.IsDir
	}
	if err := newACL.Validate(anyDir); err != nil {
		return nil, err
	}
	return BuildPlanMultiFunc(targets, func(t *FileInfo) (ACL, error) {
		if !t.IsDir {
			return ForFile(newACL, t.Mode), nil
		}
		return newACL, nil
	}, scope, props, progress)
}

// BuildPlanMultiFunc is BuildPlanMultiProgress with a per-target ACL:
// newACLFor is called for each target with its current state (the -add/
// -remove/-modify options edit every target's own ACL). Files get the ACL
// as returned, so the function must not hand a file inheritance flags.
func BuildPlanMultiFunc(targets []*FileInfo, newACLFor func(t *FileInfo) (ACL, error), scope Scope, props FSProps, progress Progress) (*Plan, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets")
	}
	type tp struct {
		t    *FileInfo
		plan *Plan
	}
	plans := make([]tp, 0, len(targets))
	total := 0
	var cb Progress
	if progress != nil {
		cb = func(n int, path string) { progress(total+n, path) }
	}
	for _, t := range targets {
		a, err := newACLFor(t)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.Path, err)
		}
		p, err := BuildPlanProgress(t, a, scope, props, cb)
		if p != nil {
			total += p.examined
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.Path, err)
		}
		plans = append(plans, tp{t, p})
	}
	// deeper targets first, so that a nested target's own plan takes
	// precedence over the outer target's walk; ties keep input order
	sort.SliceStable(plans, func(i, j int) bool {
		return strings.Count(filepath.Clean(plans[i].t.Path), string(filepath.Separator)) >
			strings.Count(filepath.Clean(plans[j].t.Path), string(filepath.Separator))
	})
	out := &Plan{Props: props}
	seen := map[string]bool{}
	for _, p := range plans {
		for _, s := range p.plan.Steps {
			key := filepath.Clean(s.Path)
			if seen[key] {
				continue
			}
			seen[key] = true
			out.Steps = append(out.Steps, s)
		}
		for _, s := range p.plan.Skipped {
			if !seen["skip:"+s] {
				seen["skip:"+s] = true
				out.Skipped = append(out.Skipped, s)
			}
		}
		out.Errors = append(out.Errors, p.plan.Errors...)
	}
	// keep the targets' own steps first, in input order, for readability
	rank := map[string]int{}
	for i, t := range targets {
		if _, ok := rank[filepath.Clean(t.Path)]; !ok {
			rank[filepath.Clean(t.Path)] = i
		}
	}
	sort.SliceStable(out.Steps, func(i, j int) bool {
		ri, oki := rank[filepath.Clean(out.Steps[i].Path)]
		rj, okj := rank[filepath.Clean(out.Steps[j].Path)]
		if oki != okj {
			return oki
		}
		return oki && ri < rj
	})
	return out, nil
}
