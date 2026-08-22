// Command facl is a terminal UI for FreeBSD NFSv4 ACLs, modelled after the
// Windows "Advanced Security Settings" dialog. It reads ACLs with getfacl(1)
// and writes them with setfacl(1).
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/olgeni/facl/acl"
	"github.com/olgeni/facl/ui"
)

const version = "1.3.0"

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: facl [-mouse] [-fs SEMANTICS] [path ...]
       facl -n [-set ACL] [-scope S] path ...        (dry run: print the setfacl commands)
       facl -set ACL|@NAME|@file:F|@- [-scope S] [-y|-check] path ...   (apply an ACL)
       facl -from PATH [-scope S] [-y|-check] path ...   (apply PATH's ACL)
       facl -add E|-remove S|-modify E [-at N] [-scope S] [-y|-check] path ...  (edit each ACL)
       facl -effective user:NAME[,group:NAME...] path ... (effective access)
       facl -chmod MODE path ...                     (what chmod would leave)
       facl [-n] -chown USER[:GROUP] [-R] path ...   (change ownership)
       facl -where PRINCIPAL | -nontrivial dir ...   (find ACL entries in a tree)
       facl -dump dir ... > F | facl -restore F [-n|-y|-check]  (snapshot / restore ACLs)
       facl -save NAME path | -show NAME | -delete-template NAME | -templates
       facl -audit [-fix [-n|-y]] dir ...            (inheritance drift report / repair)
       facl -json [-n | -effective ID | -audit | -where P | -nontrivial] path ...

Interactive NFSv4 ACL editor (getfacl/setfacl front-end). path defaults to ".";
with several paths the same ACL is edited for all of them. Exit status: 0, 1 error,
2 declined, 3 changes pending (-check) or drift (-audit).

`)
		flag.PrintDefaults()
	}
	showVersion := flag.Bool("version", false, "print version and exit")
	mouse := flag.Bool("mouse", false, "enable mouse support in the TUI (click/wheel; hold shift to select text); m toggles it at runtime")
	var o cliOptions
	flag.StringVar(&o.set, "set", "", "non-interactive: ACL to apply, in setfacl(1) syntax (e.g. 'user:bob:rwxp:fd:allow,owner@:full_set::allow,...'), @NAME for a saved template, @file:PATH for a file in getfacl/template format, @- for the same on stdin")
	flag.StringVar(&o.from, "from", "", "non-interactive: apply the ACL of PATH to the paths (like -set with that ACL)")
	flag.StringVar(&o.add, "add", "", "non-interactive: add ENTRIES (setfacl syntax, comma-separated) to each path's own ACL at position -at; files get them without inheritance flags")
	flag.StringVar(&o.remove, "remove", "", "non-interactive: remove from each path's own ACL: entry indexes, principals (user:NAME, group:NAME, owner@, group@, everyone@: all their entries) or full entries, comma-separated")
	flag.StringVar(&o.modify, "modify", "", "non-interactive: like setfacl -m on each path's own ACL: each ENTRY replaces the entry with the same principal, type and inheritance flags, or is added at -at")
	flag.IntVar(&o.at, "at", 0, "with -add/-modify: index at which new entries are inserted (0 = first, the safe place for a deny; the kernel stops at the first matching entry)")
	flag.BoolVar(&o.check, "check", false, "with -set/-from/-add/-remove/-modify/-restore: dry run that exits 3 if anything would change, 0 if nothing would (for scripts and configuration management)")
	flag.StringVar(&o.where, "where", "", "non-interactive: list every object under the paths whose ACL has an entry for PRINCIPAL (user:NAME, group:NAME, owner@, group@, everyone@): path, tab, the entries")
	flag.BoolVar(&o.nontrivial, "nontrivial", false, "non-interactive: list every object under the paths whose ACL is not the trivial one for its mode")
	flag.BoolVar(&o.dump, "dump", false, "non-interactive: print a JSON snapshot (type, mode, owner, ACL) of every object under the paths; -restore reads it")
	flag.StringVar(&o.restore, "restore", "", "non-interactive: bring the ACLs of the objects recorded in the -dump snapshot FILE back to it (asks unless -y; -n previews; -check exits 3 if anything differs)")
	flag.StringVar(&o.show, "show", "", "non-interactive: print the saved template NAME")
	flag.StringVar(&o.deleteTemplate, "delete-template", "", "non-interactive: delete the saved template NAME")
	flag.StringVar(&o.save, "save", "", "non-interactive: save the ACL of the (first) path as template NAME (use 'yank' for the paste register)")
	flag.BoolVar(&o.templates, "templates", false, "non-interactive: list saved templates")
	flag.BoolVar(&o.audit, "audit", false, "non-interactive: report descendants whose inherited entries drifted from what the tree's ACLs would propagate (exit 3 if any)")
	flag.BoolVar(&o.fix, "fix", false, "with -audit: repair the drift by propagating (asks unless -y; -n only shows the commands)")
	flag.StringVar(&o.scope, "scope", "this", "with -set, on directories: this | propagate | replace")
	flag.BoolVar(&o.dryRun, "n", false, "dry run: print the setfacl commands (or, without -set, the current ACLs) and change nothing")
	flag.BoolVar(&o.yes, "y", false, "with -set: apply without asking")
	flag.StringVar(&o.effective, "effective", "", "non-interactive: print the effective access of user:NAME or group:NAME (several, comma-separated)")
	flag.StringVar(&o.chmod, "chmod", "", "non-interactive: print the ACL a chmod to MODE would leave behind")
	flag.StringVar(&o.chown, "chown", "", "non-interactive: change ownership (USER, :GROUP or USER:GROUP), alone or with -set")
	flag.BoolVar(&o.recursive, "R", false, "with -chown: also change the ownership of all descendants")
	flag.BoolVar(&o.json, "json", false, "non-interactive: JSON output for -n (ACLs), -effective and -audit")
	fsSpec := flag.String("fs", "", "assume these file-system semantics instead of detecting them — for NFS client mounts, where the server decides: zfs[:ACLINHERIT[,ACLMODE]] (e.g. zfs:passthrough,groupmask) or ufs")
	fsRules, warnings := applyConfig(flag.CommandLine)
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "facl: warning:", w)
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("facl", version)
		return
	}
	if *fsSpec != "" {
		p, err := acl.ParseFSProps(*fsSpec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			os.Exit(2)
		}
		o.fs = &p
	}
	paths := flag.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	if o.fs == nil && len(fsRules) > 0 {
		o.fs = fsRuleFor(fsRules, paths[0]) // config file: the rule for the first path
	}
	for _, path := range paths {
		if o.templates || o.show != "" || o.deleteTemplate != "" || o.restore != "" {
			break // these modes take no paths
		}
		if _, err := os.Stat(path); err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			os.Exit(1)
		}
		ok, err := acl.IsNFSv4(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "facl:", err)
			os.Exit(1)
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "facl: %s is not on a file system with NFSv4 ACLs (ZFS or UFS with nfsv4acls)\n", path)
			os.Exit(1)
		}
	}
	if o.nonInteractive() {
		os.Exit(runCLI(o, paths, os.Stdout, os.Stdin))
	}
	if err := ui.Run(paths, *mouse, o.fs); err != nil {
		fmt.Fprintln(os.Stderr, "facl:", err)
		os.Exit(1)
	}
}
