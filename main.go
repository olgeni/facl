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

const version = "0.1.0"

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: facl [path ...]\n\nInteractive NFSv4 ACL editor (getfacl/setfacl front-end). path defaults to \".\";\nwith several paths the same ACL is edited for all of them.\n")
		flag.PrintDefaults()
	}
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("facl", version)
		return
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
	if err := ui.Run(paths...); err != nil {
		fmt.Fprintln(os.Stderr, "facl:", err)
		os.Exit(1)
	}
}
