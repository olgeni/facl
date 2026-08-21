package acl

import "io/fs"

func fsMode(m uint32) fs.FileMode { return fs.FileMode(m) }

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
