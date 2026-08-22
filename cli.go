package main

import (
	"bufio"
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
	set       string // ACL to apply (setfacl syntax)
	scope     string
	dryRun    bool
	yes       bool
	effective string
	chmod     string
	chown     string       // USER, :GROUP or USER:GROUP
	recursive bool         // -R: chown descendants too
	save      string       // save the first path's ACL as this template
	templates bool         // list templates
	audit     bool         // report inheritance drift under each path
	fix       bool         // with -audit: repair it (propagate)
	json      bool         // -json: machine-readable output for -n, -effective, -audit
	fs        *acl.FSProps // -fs: assume these semantics instead of detecting them (nil: detect)
}

func (o cliOptions) nonInteractive() bool {
	return o.set != "" || o.effective != "" || o.chmod != "" || o.chown != "" || o.dryRun || o.save != "" || o.templates || o.audit || o.json
}

// resolveSet turns the -set argument into an ACL: "@NAME" loads a template,
// anything else is parsed as setfacl syntax.
func resolveSet(spec string) (acl.ACL, error) {
	if strings.HasPrefix(spec, "@") {
		t, err := acl.LoadTemplate(strings.TrimPrefix(spec, "@"))
		if err != nil {
			return nil, err
		}
		return t.Entries, nil
	}
	a, err := acl.ParseACL(spec)
	if err != nil {
		return nil, err
	}
	for i := range a {
		acl.Resolve(&a[i])
	}
	return a, nil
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
	if o.json && (o.set != "" || o.chmod != "" || o.chown != "" || o.save != "" || o.templates || o.fix) {
		fmt.Fprintln(os.Stderr, "facl: -json is only available with -n, -effective and -audit")
		return 1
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
	case o.save != "":
		path, err := acl.SaveTemplate(o.save, targets[0].ACL, targets[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		fmt.Fprintf(out, "Saved the ACL of %s as template %q: %s\n", targets[0].Path, o.save, path)
		return 0
	case o.effective != "":
		id, err := acl.IdentityFor(o.effective)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		if o.json {
			doc := jsonEffectiveDoc{FS: toJSONFS(props), Files: []jsonEffective{}}
			for _, fi := range targets {
				doc.Files = append(doc.Files, toJSONEffective(fi, id, props.OwnerImplied()))
			}
			if err := writeJSON(out, doc); err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			return 0
		}
		for _, fi := range targets {
			printEffective(out, fi, id, props.OwnerImplied())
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
	case o.set != "" || o.chown != "":
		scope, err := parseScope(o.scope)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			return 1
		}
		plan := &acl.Plan{Props: props}
		if o.set != "" {
			newACL, err := resolveSet(o.set)
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
			prog, done := ttyProgress()
			plan, err = acl.BuildPlanMultiProgress(targets, newACL, scope, props, prog)
			done()
			if err != nil {
				fmt.Fprintln(os.Stderr, "facl:", err)
				return 1
			}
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
		if changed[0].Path == root.Path {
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
