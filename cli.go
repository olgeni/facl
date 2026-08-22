package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/olgeni/facl/acl"
)

// cliOptions are the non-interactive flags.
type cliOptions struct {
	set            string // ACL to apply (setfacl syntax)
	scope          string
	dryRun         bool
	yes            bool
	effective      string
	chmod          string
	chown          string       // USER, :GROUP or USER:GROUP
	recursive      bool         // -R: chown descendants too
	save           string       // save the first path's ACL as this template
	templates      bool         // list templates
	audit          bool         // report inheritance drift under each path
	fix            bool         // with -audit: repair it (propagate)
	json           bool         // -json: machine-readable output for -n, -effective, -audit
	fs             *acl.FSProps // -fs: assume these semantics instead of detecting them (nil: detect)
	add            string       // -add ENTRIES: edit each target's own ACL
	at             int          // -at N: where -add/-modify insert (0 = first)
	remove         string       // -remove SPECS: indexes, principals or entries, comma-separated
	modify         string       // -modify ENTRIES: replace same principal/type/flags (setfacl -m)
	from           string       // -from PATH: apply PATH's ACL
	check          bool         // -check: dry run, exit 3 if anything would change
	where          string       // -where PRINCIPAL: list objects whose ACL names it
	nontrivial     bool         // -nontrivial: list objects with a non-trivial ACL
	dump           bool         // -dump: JSON snapshot of every object under the paths
	restore        string       // -restore FILE: bring the ACLs back to a -dump snapshot
	show           string       // -show NAME: print a template
	deleteTemplate string       // -delete-template NAME
}

func (o cliOptions) nonInteractive() bool {
	return o.set != "" || o.effective != "" || o.chmod != "" || o.chown != "" || o.dryRun || o.save != "" || o.templates || o.audit || o.json ||
		o.add != "" || o.remove != "" || o.modify != "" || o.from != "" || o.check || o.where != "" || o.nontrivial || o.dump || o.restore != "" || o.show != "" || o.deleteTemplate != ""
}

// edits returns the -add/-remove/-modify options as Edits.
func (o cliOptions) edits() (acl.Edits, error) {
	e := acl.Edits{At: o.at}
	var err error
	if o.add != "" {
		if e.Add, err = parseEntries(o.add); err != nil {
			return e, fmt.Errorf("-add: %w", err)
		}
	}
	if o.modify != "" {
		if e.Modify, err = parseEntries(o.modify); err != nil {
			return e, fmt.Errorf("-modify: %w", err)
		}
	}
	if o.remove != "" {
		for _, s := range strings.Split(o.remove, ",") {
			if s = strings.TrimSpace(s); s != "" {
				e.Remove = append(e.Remove, s)
			}
		}
	}
	return e, nil
}

func parseEntries(spec string) (acl.ACL, error) {
	a, err := acl.ParseACL(spec)
	if err != nil {
		return nil, err
	}
	for i := range a {
		acl.Resolve(&a[i])
	}
	return a, nil
}

// resolveSet turns the -set argument into an ACL: "@NAME" loads a template,
// "@file:PATH" (or "@/…", "@./…", "@../…") a file in template/getfacl format,
// "@-" the same from stdin, anything else is parsed as setfacl syntax.
func resolveSet(spec string, in io.Reader) (acl.ACL, error) {
	switch {
	case spec == "@-":
		return acl.ParseACLText("stdin", in)
	case strings.HasPrefix(spec, "@file:"):
		return acl.LoadACLFile(strings.TrimPrefix(spec, "@file:"))
	case strings.HasPrefix(spec, "@/"), strings.HasPrefix(spec, "@./"), strings.HasPrefix(spec, "@../"):
		return acl.LoadACLFile(spec[1:])
	case strings.HasPrefix(spec, "@"):
		t, err := acl.LoadTemplate(strings.TrimPrefix(spec, "@"))
		if err != nil {
			return nil, err
		}
		return t.Entries, nil
	}
	return parseEntries(spec)
}

// parseChown resolves "USER", ":GROUP" or "USER:GROUP" to ids (-1 = keep).
func parseChown(spec string) (uid, gid int, err error) {
	uid, gid = -1, -1
	u, g, _ := strings.Cut(spec, ":")
	if u != "" {
		if uid, err = acl.LookupUID(u); err != nil {
			return
		}
	}
	if g != "" {
		if gid, err = acl.LookupGID(g); err != nil {
			return
		}
	}
	if uid < 0 && gid < 0 {
		err = fmt.Errorf("-chown %q: nothing to change", spec)
	}
	return
}

// ttyProgress returns a Progress that writes a one-line counter to stderr
// when stderr is a terminal, and nil otherwise (scripts stay quiet). Call the
// returned done() to clear the line.
func ttyProgress() (acl.Progress, func()) {
	if _, err := unix.IoctlGetWinsize(int(os.Stderr.Fd()), unix.TIOCGWINSZ); err != nil {
		return nil, func() {}
	}
	last := 0
	return func(n int, path string) {
			if n-last < 50 && n > 1 {
				return
			}
			last = n
			fmt.Fprintf(os.Stderr, "\r\033[K# examined %d: %s", n, path)
		}, func() {
			if last > 0 {
				fmt.Fprint(os.Stderr, "\r\033[K")
			}
		}
}

// runCLI executes the non-interactive modes; it returns an exit status.
func runCLI(o cliOptions, paths []string, out io.Writer, in io.Reader) int {
	if o.json && (o.set != "" || o.chmod != "" || o.chown != "" || o.save != "" || o.templates || o.fix ||
		o.add != "" || o.remove != "" || o.modify != "" || o.from != "" || o.restore != "" || o.show != "" || o.deleteTemplate != "") {
		fmt.Fprintln(os.Stderr, "facl: -json is only available with -n, -effective, -audit, -where, -nontrivial and -dump")
		return 1
	}
	if o.check {
		o.dryRun = true
	}
	if n := btoi(o.set != "") + btoi(o.from != "") + btoi(o.add != "" || o.remove != "" || o.modify != ""); n > 1 {
		fmt.Fprintln(os.Stderr, "facl: -set, -from and -add/-remove/-modify are mutually exclusive")
		return 1
	}
	// modes that do not take paths
	switch {
	case o.templates:
		ts, err := acl.ListTemplates()
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		dir, _ := acl.StateDir()
		fmt.Fprintf(out, "# templates in %s (use with -set @NAME)\n", dir)
		for _, t := range ts {
			fmt.Fprintf(out, "%-16s %3d entries  %s  %s\n", t.Name, len(t.Entries), t.Saved.Format("2006-01-02 15:04"), t.From)
		}
		return 0
	case o.show != "":
		t, err := acl.LoadTemplate(o.show)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		fmt.Fprintf(out, "# template %s: %d entries, from %s", t.Name, len(t.Entries), t.From)
		if !t.Saved.IsZero() {
			fmt.Fprintf(out, ", saved %s", t.Saved.Format("2006-01-02 15:04"))
		}
		fmt.Fprintf(out, " (%s)\n", t.Path)
		fmt.Fprint(out, t.Entries.Lines())
		return 0
	case o.deleteTemplate != "":
		if err := acl.DeleteTemplate(o.deleteTemplate); err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		fmt.Fprintf(out, "Deleted template %q.\n", o.deleteTemplate)
		return 0
	case o.restore != "":
		return runRestore(o, out, in)
	}
	infos, err := acl.LoadMany(paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, "facl:", err)
		return 1
	}
	targets := make([]*acl.FileInfo, len(infos))
	for i := range infos {
		targets[i] = &infos[i]
	}
	props := acl.ResolveProps(paths[0], o.fs)

	switch {
	case o.audit:
		status := 0
		doc := jsonAuditDoc{FS: toJSONFS(props), Reports: []jsonAudit{}}
		for _, fi := range targets {
			prog, done := ttyProgress()
			rep, err := acl.AuditProgress(fi, props, prog)
			done()
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			if o.json {
				doc.Reports = append(doc.Reports, toJSONAudit(rep))
			} else {
				printAudit(out, rep, props)
			}
			if rep.Clean() {
				continue
			}
			status = 3
			if !o.fix {
				continue
			}
			printPlan(out, rep.Plan, acl.ScopePropagate, props, fi)
			if o.dryRun {
				continue
			}
			if !o.yes {
				fmt.Fprintf(out, "Fix %d path(s)? [y/N] ", len(rep.Plan.Changed()))
				line, _ := bufio.NewReader(in).ReadString('\n')
				if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
					fmt.Fprintln(out, "Not applied.")
					continue
				}
			}
			if errs := rep.Plan.Execute(nil); len(errs) > 0 {
				for _, e := range errs {
					fmt.Fprintln(os.Stderr, "facl:", e)
				}
				return 1
			}
			fmt.Fprintf(out, "Fixed %d path(s).\n", len(rep.Plan.Changed()))
			status = 0
		}
		if o.json {
			if err := writeJSON(out, doc); err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
		}
		return status
	case o.where != "" || o.nontrivial:
		return runWhere(o, paths, props, out)
	case o.dump:
		return runDump(paths, props, out)
	case o.save != "":
		path, err := acl.SaveTemplate(o.save, targets[0].ACL, targets[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		fmt.Fprintf(out, "Saved the ACL of %s as template %q: %s\n", targets[0].Path, o.save, path)
		return 0
	case o.effective != "":
		var ids []acl.Identity
		for _, spec := range strings.Split(o.effective, ",") {
			id, err := acl.IdentityFor(strings.TrimSpace(spec))
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			ids = append(ids, id)
		}
		if o.json {
			doc := jsonEffectiveDoc{FS: toJSONFS(props), Files: []jsonEffective{}}
			for _, id := range ids {
				for _, fi := range targets {
					doc.Files = append(doc.Files, toJSONEffective(fi, id, props.OwnerImplied()))
				}
			}
			if err := writeJSON(out, doc); err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			return 0
		}
		for _, id := range ids {
			for _, fi := range targets {
				printEffective(out, fi, id, props.OwnerImplied())
			}
		}
		return 0
	case o.chmod != "":
		for _, fi := range targets {
			mode, err := acl.ParseMode(o.chmod, fi.Mode, fi.IsDir)
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			res, err := acl.Chmod(fi.ACL, mode, fi.IsDir, props)
			fmt.Fprintf(out, "# %s: chmod %04o under %s\n# %s\n", fi.Path, mode, props, acl.ChmodDescribe(props))
			if err != nil {
				fmt.Fprintf(out, "# error: %v\n", err)
				continue
			}
			fmt.Fprint(out, res.Lines())
			fmt.Fprintf(out, "# mode derived from that ACL: %04o\n", acl.DerivedMode(res, fi.UID, fi.GID, props))
		}
		return 0
	case o.set != "" || o.from != "" || o.add != "" || o.remove != "" || o.modify != "" || o.chown != "":
		scope, err := parseScope(o.scope)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		plan := &acl.Plan{Props: props}
		edits, err := o.edits()
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		switch {
		case o.set != "" || o.from != "":
			var newACL acl.ACL
			if o.set != "" {
				newACL, err = resolveSet(o.set, in)
			} else {
				var fi *acl.FileInfo
				if fi, err = acl.Load(o.from); err == nil {
					newACL = fi.ACL
				}
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			prog, done := ttyProgress()
			plan, err = acl.BuildPlanMultiProgress(targets, newACL, scope, props, prog)
			done()
		case !edits.Empty():
			prog, done := ttyProgress()
			plan, err = acl.BuildPlanMultiFunc(targets, func(t *acl.FileInfo) (acl.ACL, error) {
				return edits.Apply(t.ACL, t.IsDir)
			}, scope, props, prog)
			done()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		if o.chown != "" {
			uid, gid, err := parseChown(o.chown)
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			for _, t := range targets {
				plan.AddChown(t, uid, gid, o.recursive)
			}
		}
		printPlan(out, plan, scope, props, targets[0])
		if plan.Empty() {
			return 0
		}
		if o.check {
			return 3
		}
		if o.dryRun {
			return 0
		}
		n := len(plan.Changed()) + len(plan.Chowns)
		if !o.yes {
			fmt.Fprintf(out, "Apply %d change(s)? [y/N] ", n)
			line, _ := bufio.NewReader(in).ReadString('\n')
			if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
				fmt.Fprintln(out, "Not applied.")
				return 2
			}
		}
		if errs := plan.Execute(nil); len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintln(os.Stderr, "facl:", e)
			}
			return 1
		}
		fmt.Fprintf(out, "Applied %d change(s).\n", n)
		return 0
	default:
		// -n without -set: show what facl sees (ACLs and properties)
		if o.json {
			doc := jsonListing{FS: toJSONFS(props), Files: []jsonFile{}}
			for _, fi := range targets {
				doc.Files = append(doc.Files, toJSONFile(fi))
			}
			if err := writeJSON(out, doc); err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			return 0
		}
		fmt.Fprintf(out, "# %s\n", props)
		for _, fi := range targets {
			fmt.Fprintf(out, "# file: %s (%s, %04o, owner %s, group %s)\n", fi.Path, kind(fi), fi.Mode.Perm(), fi.Owner, fi.Group)
			fmt.Fprint(out, fi.ACL.Lines())
		}
		return 0
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// runWhere lists the objects under paths whose ACL has entries that apply
// to the -where principal — for user:NAME: their own entries, those of the
// groups they are in, owner@ where they own the object and group@ where
// their group does (everyone@ is not listed, it applies to everybody, but
// it counts in the effective result); for group:NAME: the group's entries
// and group@ where it is the owning group; owner@/group@/everyone@: those
// tags literally — or (-nontrivial) a non-trivial ACL. One line per match:
// path, a tab, the entries, and for a user/group a tab and the effective
// access they have there.
func runWhere(o cliOptions, paths []string, props acl.FSProps, out io.Writer) int {
	var want acl.Entry // literal tag (owner@, group@, everyone@)
	var id acl.Identity
	byIdentity := false
	query := "nontrivial"
	if o.where != "" {
		var err error
		if want, err = acl.PrincipalEntry(o.where); err != nil {
			fmt.Fprintf(os.Stderr, "facl: -where %q: use user:NAME, group:NAME, owner@, group@ or everyone@\n", o.where)
			return 1
		}
		query = want.Principal()
		if want.Tag.HasQualifier() {
			if id, err = acl.IdentityFor(query); err != nil {
				fmt.Fprintf(os.Stderr, "facl: -where %s: %v\n", query, err)
				return 1
			}
			byIdentity = true
		}
	}
	applies := func(fi *acl.FileInfo, e acl.Entry) bool {
		if !byIdentity {
			return e.SamePrincipal(want)
		}
		switch e.Tag {
		case acl.TagUser:
			return id.UID >= 0 && e.ID == id.UID
		case acl.TagGroup:
			return id.InGroup(e.ID)
		case acl.TagOwner:
			return id.UID >= 0 && fi.UID == id.UID
		case acl.TagGroupObj:
			return id.InGroup(fi.GID)
		}
		return false
	}
	type hit struct {
		fi      acl.FileInfo
		entries acl.ACL
		granted acl.Perm
	}
	var hits []hit
	examined := 0
	prog, done := ttyProgress()
	skipped, errs := acl.Walk(paths, prog, func(fi *acl.FileInfo) {
		examined++
		var m acl.ACL
		if o.where != "" {
			for _, e := range fi.ACL {
				if applies(fi, e) {
					m = append(m, e)
				}
			}
		} else if !acl.IsTrivial(fi.ACL) {
			m = fi.ACL
		}
		if len(m) > 0 {
			h := hit{fi: *fi, entries: m}
			if byIdentity {
				h.granted = acl.EffectiveAccess(fi.ACL, fi.UID, fi.GID, id, props.OwnerImplied()).Granted()
			}
			hits = append(hits, h)
		}
	})
	done()
	if o.json {
		doc := jsonWhereDoc{FS: toJSONFS(props), Query: query, Examined: examined, Files: []jsonWhere{}, Skipped: nonNil(skipped), Errors: []string{}}
		for _, h := range hits {
			j := jsonWhere{Path: h.fi.Path, Type: kind(&h.fi), Entries: toJSONACL(h.entries)}
			if byIdentity {
				j.Granted, j.Summary = compact(h.granted.Short()), acl.Summary(h.granted)
			}
			doc.Files = append(doc.Files, j)
		}
		for _, e := range errs {
			doc.Errors = append(doc.Errors, e.Error())
		}
		if err := writeJSON(out, doc); err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(out, "# %s: %d of %d object(s) under %s", query, len(hits), examined, strings.Join(paths, " "))
	if len(skipped) > 0 {
		fmt.Fprintf(out, ", %d symlink(s) skipped", len(skipped))
	}
	fmt.Fprintln(out)
	for _, e := range errs {
		fmt.Fprintf(out, "# warning: %v\n", e)
	}
	for _, h := range hits {
		if byIdentity {
			fmt.Fprintf(out, "%s\t%s\t%s\n", h.fi.Path, h.entries.String(), h.granted.Short())
		} else {
			fmt.Fprintf(out, "%s\t%s\n", h.fi.Path, h.entries.String())
		}
	}
	return 0
}

// runDump prints a JSON snapshot (the -n -json listing) of every object
// under paths; -restore reads it back.
func runDump(paths []string, props acl.FSProps, out io.Writer) int {
	doc := jsonListing{FS: toJSONFS(props), Files: []jsonFile{}}
	prog, done := ttyProgress()
	skipped, errs := acl.Walk(paths, prog, func(fi *acl.FileInfo) {
		doc.Files = append(doc.Files, toJSONFile(fi))
	})
	done()
	doc.Skipped = skipped
	for _, e := range errs {
		doc.Errors = append(doc.Errors, e.Error())
	}
	if err := writeJSON(out, doc); err != nil {
		fmt.Fprintln(os.Stderr, "facl:", err)
		return 1
	}
	return 0
}

// runRestore brings the objects recorded by -dump back to the snapshot:
// one step per object whose ACL differs, applied with the usual diff-based
// setfacl edits, and a chown step per object whose owner or group differs
// (changing the owner needs root; the pre-flight says so). Modes follow the
// ACL. Objects missing on disk are reported and skipped; objects not in the
// snapshot are left alone.
func runRestore(o cliOptions, out io.Writer, in io.Reader) int {
	data, err := os.ReadFile(o.restore)
	if err != nil {
		fmt.Fprintln(os.Stderr, "facl:", err)
		return 1
	}
	var doc jsonListing
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Files) == 0 {
		fmt.Fprintf(os.Stderr, "facl: %s: not a facl -dump snapshot (%v)\n", o.restore, err)
		return 1
	}
	paths := make([]string, 0, len(doc.Files))
	for _, f := range doc.Files {
		paths = append(paths, f.Path)
	}
	props := acl.ResolveProps(paths[0], o.fs)
	infos, errs := acl.LoadBatched(paths)
	cur := map[string]*acl.FileInfo{}
	for i := range infos {
		cur[infos[i].Path] = &infos[i]
	}
	plan := &acl.Plan{Props: props}
	var first *acl.FileInfo
	missing := 0
	for _, f := range doc.Files {
		fi, ok := cur[f.Path]
		if !ok {
			missing++
			continue
		}
		if first == nil {
			first = fi
		}
		if f.Type != kind(fi) {
			plan.Errors = append(plan.Errors, fmt.Errorf("%s: is a %s now, was a %s in the snapshot; skipped", f.Path, kind(fi), f.Type))
			continue
		}
		want, err := fromJSONACL(f.ACL)
		if err != nil {
			plan.Errors = append(plan.Errors, fmt.Errorf("%s: %w; skipped", f.Path, err))
			continue
		}
		want = props.Normalize(want, fi.IsDir)
		plan.Steps = append(plan.Steps, acl.Step{Path: fi.Path, IsDir: fi.IsDir, UID: fi.UID, GID: fi.GID, Old: fi.ACL, New: want, Edit: acl.Diff(fi.ACL, want)})
		if f.UID != fi.UID || f.GID != fi.GID {
			c := acl.ChownStep{Path: fi.Path, UID: -1, GID: -1, OldUID: fi.UID, OldGID: fi.GID}
			if f.UID != fi.UID {
				c.UID = f.UID
			}
			if f.GID != fi.GID {
				c.GID = f.GID
			}
			plan.Chowns = append(plan.Chowns, c)
		}
	}
	for _, e := range errs {
		plan.Errors = append(plan.Errors, e)
	}
	fmt.Fprintf(out, "# restore from %s: %d object(s) in the snapshot, %d missing on disk\n", o.restore, len(doc.Files), missing)
	printPlan(out, plan, acl.ScopeThisOnly, props, first)
	if plan.Empty() {
		return 0
	}
	if o.check {
		return 3
	}
	if o.dryRun {
		return 0
	}
	n := len(plan.Changed()) + len(plan.Chowns)
	if !o.yes {
		fmt.Fprintf(out, "Restore %d change(s)? [y/N] ", n)
		line, _ := bufio.NewReader(in).ReadString('\n')
		if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
			fmt.Fprintln(out, "Not applied.")
			return 2
		}
	}
	if errs := plan.Execute(nil); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, "facl:", e)
		}
		return 1
	}
	fmt.Fprintf(out, "Restored %d change(s).\n", n)
	return 0
}

func kind(fi *acl.FileInfo) string {
	if fi.IsDir {
		return "directory"
	}
	return "file"
}

func parseScope(s string) (acl.Scope, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "this", "this-only", "thisonly":
		return acl.ScopeThisOnly, nil
	case "propagate":
		return acl.ScopePropagate, nil
	case "replace":
		return acl.ScopeReplace, nil
	}
	return 0, fmt.Errorf("invalid -scope %q: use this, propagate or replace", s)
}

// printPlan writes the plan as a shell-pasteable script with comments.
func printPlan(out io.Writer, p *acl.Plan, scope acl.Scope, props acl.FSProps, root *acl.FileInfo) {
	changed := p.Changed()
	fmt.Fprintf(out, "# scope: %s\n", scope)
	if scope != acl.ScopeThisOnly {
		fmt.Fprintf(out, "# inheritance: %s (%s)\n", props, props.Describe())
	}
	fmt.Fprintf(out, "# %d path(s) examined, %d to change, %d unchanged", len(p.Steps), len(changed), len(p.Steps)-len(changed))
	if len(p.Skipped) > 0 {
		fmt.Fprintf(out, ", %d symlink(s) skipped", len(p.Skipped))
	}
	fmt.Fprintln(out)
	for _, e := range p.Errors {
		fmt.Fprintf(out, "# warning: %v\n", e)
	}
	if me, err := user.Current(); err == nil {
		if id, err := acl.IdentityFor("user:" + me.Username); err == nil {
			for _, pr := range p.Preflight(id, props.OwnerImplied()) {
				fmt.Fprintf(out, "# warning: %s\n", pr)
			}
		}
	}
	for _, g := range p.Groups() {
		fmt.Fprintf(out, "%s <<'EOF'\n", acl.CommandLine(g.Args, "-"))
		for _, f := range g.Files {
			fmt.Fprintln(out, f)
		}
		fmt.Fprintln(out, "EOF")
	}
	for _, c := range p.Chowns {
		fmt.Fprintln(out, c.String())
	}
	if len(p.Chowns) > 0 {
		fmt.Fprintln(out, "# (ownership changes run after the ACL changes; changing the owner to another user requires root)")
	}
	if len(changed) > 0 {
		fmt.Fprintf(out, "# resulting ACL of %s:\n", changed[0].Path)
		for _, line := range strings.Split(strings.TrimRight(changed[0].New.Lines(), "\n"), "\n") {
			fmt.Fprintf(out, "#   %s\n", strings.TrimSpace(line))
		}
		if root != nil && changed[0].Path == root.Path {
			fmt.Fprintf(out, "# mode after apply (derived from the ACL by the kernel): %04o\n", acl.DerivedMode(changed[0].New, root.UID, root.GID, props))
		}
	} else if len(p.Chowns) == 0 {
		fmt.Fprintln(out, "# nothing to do")
	}
}

func printEffective(out io.Writer, fi *acl.FileInfo, id acl.Identity, implied acl.Perm) {
	res := acl.EffectiveAccess(fi.ACL, fi.UID, fi.GID, id, implied)
	fmt.Fprintf(out, "# %s: effective access for %s (%s)\n", fi.Path, id.Label, id.Describe())
	fmt.Fprintf(out, "# %s  %s\n", acl.Summary(res.Granted()), res.Granted().Short())
	for i, r := range res {
		pi := acl.PermTable[i]
		mark := "-"
		if r.Verdict.Granted() {
			mark = "+"
		}
		by := ""
		if r.Entry >= 0 && r.Entry < len(fi.ACL) {
			by = fmt.Sprintf("  (#%d %s)", r.Entry, fi.ACL[r.Entry].String())
		}
		fmt.Fprintf(out, "%s %c %-16s %-16s%s\n", mark, pi.Short, pi.Long, r.Verdict, by)
	}
}

func printAudit(out io.Writer, r *acl.AuditReport, props acl.FSProps) {
	fmt.Fprintf(out, "# audit: %s (%s)\n# %s\n", r.Root, props, r.Summary())
	if len(r.Skipped) > 0 {
		fmt.Fprintf(out, "# %d symlink(s) skipped\n", len(r.Skipped))
	}
	for _, e := range r.Errors {
		fmt.Fprintf(out, "# warning: %v\n", e)
	}
	for _, d := range r.Drifts {
		what := "inherited entries differ"
		if d.OrderOnly {
			what = "ordering only"
		}
		fmt.Fprintf(out, "%s: %s\n", d.Path, what)
		if d.OrderOnly {
			continue
		}
		fmt.Fprintln(out, "  has:")
		for _, e := range d.Have {
			fmt.Fprintf(out, "    %s\n", e.String())
		}
		fmt.Fprintln(out, "  should have:")
		for _, e := range d.Want {
			fmt.Fprintf(out, "    %s\n", e.String())
		}
	}
}
