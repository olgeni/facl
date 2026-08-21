package ui

import "io/fs"

func fsMode(perm uint32, isDir bool) fs.FileMode {
	m := fs.FileMode(perm)
	if isDir {
		m |= fs.ModeDir
	}
	return m
}
