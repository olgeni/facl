package acl

import (
	"os"
	"path/filepath"
	"sort"
)

// Walk visits every path and, for directories, every descendant, breadth
// first, reading ACLs in batches (one getfacl per tree level, like the
// planner). Symlinks inside the trees are skipped and reported; the paths
// given are followed like getfacl(1) does. visit is called once per object;
// progress (may be nil) is called with the running count.
func Walk(paths []string, progress Progress, visit func(fi *FileInfo)) (skipped []string, errs []error) {
	level := append([]string{}, paths...)
	n := 0
	for len(level) > 0 {
		infos, e := LoadBatched(level)
		errs = append(errs, e...)
		var next []string
		for i := range infos {
			fi := &infos[i]
			n++
			if progress != nil {
				progress(n, fi.Path)
			}
			visit(fi)
			if !fi.IsDir {
				continue
			}
			entries, err := os.ReadDir(fi.Path)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, de := range entries {
				full := filepath.Join(fi.Path, de.Name())
				if de.Type()&os.ModeSymlink != 0 {
					skipped = append(skipped, full)
					continue
				}
				next = append(next, full)
			}
		}
		level = next
	}
	return skipped, errs
}

// LoadBatched reads the ACLs of paths in batches; a failing batch is retried
// path by path so that one unreadable path only loses itself.
func LoadBatched(paths []string) (infos []FileInfo, errs []error) {
	const batch = 2000
	for i := 0; i < len(paths); i += batch {
		j := min(i+batch, len(paths))
		got, err := LoadMany(paths[i:j])
		if err == nil {
			infos = append(infos, got...)
			continue
		}
		for k := i; k < j; k++ {
			one, err := LoadMany(paths[k : k+1])
			if err != nil {
				errs = append(errs, err)
				continue
			}
			infos = append(infos, one...)
		}
	}
	return infos, errs
}
