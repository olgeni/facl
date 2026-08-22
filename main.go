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
		fmt.Fprintf(os.Stderr, "usage: facl [path ...]\n       facl -n [-set ACL] [-scope S] path ...      (dry run: print the setfacl commands)\n       facl -set ACL [-scope S] [-y] path ...     (apply non-interactively)\n       facl -effective user:NAME path ...         (print effective access)\n       facl -chmod MODE path ...                  (print what chmod would leave)\n       facl [-n] -chown USER[:GROUP] [-R] path ... (change ownership)\n       facl -save NAME path | facl -templates       (templates; -set @NAME applies one)\n       facl -audit [-fix [-n|-y]] dir ...          (inheritance drift report / repair)\n       facl -json [-n | -effective ID | -audit] path ...  (machine-readable output)\n\nInteractive NFSv4 ACL editor (getfacl/setfacl front-end). path defaults to \".\";\nwith several paths the same ACL is edited for all of them.\n\n")
		flag.PrintDefaults()
	}
	showVersion := flag.Bool("version", false, "print version and exit")
	mouse := flag.Bool("mouse", false, "enable mouse support in the TUI (click/wheel; hold shift to select text); m toggles it at runtime")
	var o cliOptions
	flag.StringVar(&o.set, "set", "", "non-interactive: ACL to apply, in setfacl(1) syntax (e.g. 'user:bob:rwxp:fd:allow,owner@:full_set::allow,...') or @NAME for a saved template")
	flag.StringVar(&o.save, "save", "", "non-interactive: save the ACL of the (first) path as template NAME (use 'yank' for the paste register)")
	flag.BoolVar(&o.templates, "templates", false, "non-interactive: list saved templates")
	flag.BoolVar(&o.audit, "audit", false, "non-interactive: report descendants whose inherited entries drifted from what the tree's ACLs would propagate (exit 3 if any)")
	flag.BoolVar(&o.fix, "fix", false, "with -audit: repair the drift by propagating (asks unless -y; -n only shows the commands)")
	flag.StringVar(&o.scope, "scope", "this", "with -set, on directories: this | propagate | replace")
	flag.BoolVar(&o.dryRun, "n", false, "dry run: print the setfacl commands (or, without -set, the current ACLs) and change nothing")
	flag.BoolVar(&o.yes, "y", false, "with -set: apply without asking")
	flag.StringVar(&o.effective, "effective", "", "non-interactive: print the effective access of user:NAME or group:NAME")
	flag.StringVar(&o.chmod, "chmod", "", "non-interactive: print the ACL a chmod to MODE would leave behind")
	flag.StringVar(&o.chown, "chown", "", "non-interactive: change ownership (USER, :GROUP or USER:GROUP), alone or with -set")
	flag.BoolVar(&o.recursive, "R", false, "with -chown: also change the ownership of all descendants")
	flag.BoolVar(&o.json, "json", false, "non-interactive: JSON output for -n (ACLs), -effective and -audit")
	fsSpec := flag.String("fs", "", "assume these file-system semantics instead of detecting them — for NFS client mounts, where the server decides: zfs[:ACLINHERIT[,ACLMODE]] (e.g. zfs:passthrough,groupmask) or ufs")
	for _, w := range applyConfig(flag.CommandLine) {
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
	for _, path := range paths {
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
