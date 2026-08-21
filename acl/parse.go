package acl

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// ParsePerms parses a permission string in short ("rwxp---", "rx") or long
// ("read_data/execute", "full_set") form.
func ParsePerms(s string) (Perm, error) {
	if s == "" {
		return 0, nil
	}
	if strings.Contains(s, "/") || strings.Contains(s, "_") || len(s) > NumPerms {
		return parseLongPerms(s)
	}
	var p Perm
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' {
			continue
		}
		found := false
		for _, pi := range PermTable {
			if pi.Short == c {
				p |= pi.Perm
				found = true
				break
			}
		}
		if !found {
			// maybe a long name like "read" that happens to be short; retry long
			return parseLongPerms(s)
		}
	}
	return p, nil
}

func parseLongPerms(s string) (Perm, error) {
	var p Perm
	for _, name := range strings.Split(s, "/") {
		switch name {
		case "":
			continue
		case "full_set":
			p |= FullSet
			continue
		case "modify_set":
			p |= ModifySet
			continue
		case "read_set":
			p |= ReadSet
			continue
		case "write_set":
			p |= WriteSet
			continue
		}
		found := false
		for _, pi := range PermTable {
			if pi.Long == name {
				p |= pi.Perm
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("unknown permission %q", name)
		}
	}
	return p, nil
}

// ParseFlags parses inheritance flags in short ("fd-n---", "fdI") or long
// ("file_inherit/dir_inherit") form.
func ParseFlags(s string) (Flag, error) {
	if s == "" {
		return 0, nil
	}
	if strings.Contains(s, "/") || strings.Contains(s, "_") {
		var f Flag
		for _, name := range strings.Split(s, "/") {
			if name == "" {
				continue
			}
			found := false
			for _, fi := range FlagTable {
				if fi.Long == name {
					f |= fi.Flag
					found = true
					break
				}
			}
			if !found {
				return 0, fmt.Errorf("unknown flag %q", name)
			}
		}
		return f, nil
	}
	var f Flag
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == 'S' || c == 'F' { // S/F: audit flags, ignored
			continue
		}
		found := false
		for _, fi := range FlagTable {
			if fi.Short == c {
				f |= fi.Flag
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("unknown flag %q", string(c))
		}
	}
	return f, nil
}

// ParseTag parses a tag name ("owner@", "user", "u", "group", "g", ...).
func ParseTag(s string) (Tag, error) {
	switch s {
	case "owner@":
		return TagOwner, nil
	case "group@":
		return TagGroupObj, nil
	case "everyone@":
		return TagEveryone, nil
	case "user", "u":
		return TagUser, nil
	case "group", "g":
		return TagGroup, nil
	}
	return 0, fmt.Errorf("unknown ACL tag %q", s)
}

// ParseEntry parses one NFSv4 ACL entry in getfacl/setfacl syntax:
//
//	tag[:qualifier]:perms:flags:type[:id]
//
// The optional trailing numeric id is what getfacl -i appends for user and
// group entries. Leading/trailing whitespace is ignored.
func ParseEntry(line string) (Entry, error) {
	line = strings.TrimSpace(line)
	f := strings.Split(line, ":")
	if len(f) < 4 {
		return Entry{}, fmt.Errorf("malformed NFSv4 ACL entry %q", line)
	}
	tag, err := ParseTag(f[0])
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Tag: tag, ID: -1}
	var perms, flags, typ string
	if tag.HasQualifier() {
		if len(f) < 5 {
			return Entry{}, fmt.Errorf("malformed NFSv4 ACL entry %q: missing qualifier", line)
		}
		// The qualifier may in theory contain ':'; take the last 3 or 4
		// fields as perms:flags:type[:id] and join the rest.
		rest := f[1:]
		n := len(rest)
		if n >= 4 {
			if id, err := strconv.Atoi(rest[n-1]); err == nil && isType(rest[n-2]) {
				e.ID = id
				rest = rest[:n-1]
				n--
			}
		}
		if n < 4 {
			return Entry{}, fmt.Errorf("malformed NFSv4 ACL entry %q", line)
		}
		e.Name = strings.Join(rest[:n-3], ":")
		perms, flags, typ = rest[n-3], rest[n-2], rest[n-1]
		if e.ID < 0 {
			if id, err := strconv.Atoi(e.Name); err == nil {
				// numeric qualifier (getfacl -n or unresolvable name)
				e.ID = id
				e.Name = ""
			}
		}
	} else {
		if len(f) != 4 {
			return Entry{}, fmt.Errorf("malformed NFSv4 ACL entry %q", line)
		}
		perms, flags, typ = f[1], f[2], f[3]
	}
	if e.Perms, err = ParsePerms(perms); err != nil {
		return Entry{}, fmt.Errorf("entry %q: %w", line, err)
	}
	if e.Flags, err = ParseFlags(flags); err != nil {
		return Entry{}, fmt.Errorf("entry %q: %w", line, err)
	}
	switch typ {
	case "allow":
	case "deny":
		e.Deny = true
	case "audit", "alarm":
		// NFSv4 defines them, setfacl(1) parses them, but the FreeBSD kernel
		// refuses them: acl_nfs4_check() in sys/kern/subr_acl_nfs4.c says
		// "Disallow ACL_ENTRY_TYPE_AUDIT and ACL_ENTRY_TYPE_ALARM for now"
		// (acl_set_file fails with EINVAL), so facl does not model them.
		return Entry{}, fmt.Errorf("entry %q: %s entries are not supported by the FreeBSD kernel (acl_set_file returns EINVAL); only allow and deny can be stored", line, typ)
	default:
		return Entry{}, fmt.Errorf("entry %q: unknown type %q (POSIX.1e ACL?)", line, typ)
	}
	return e, nil
}

func isType(s string) bool {
	return s == "allow" || s == "deny" || s == "audit" || s == "alarm"
}

// ParseACL parses a comma- or newline-separated list of entries.
func ParseACL(s string) (ACL, error) {
	var a ACL
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' }) {
		if i := strings.IndexByte(part, '#'); i >= 0 {
			part = part[:i]
		}
		if strings.TrimSpace(part) == "" {
			continue
		}
		e, err := ParseEntry(part)
		if err != nil {
			return nil, err
		}
		a = append(a, e)
	}
	return a, nil
}

// FileInfo is the result of reading a file's ACL and ownership.
type FileInfo struct {
	Path  string
	Owner string // owner name as reported by getfacl
	Group string
	Mode  fs.FileMode // permission bits (and type bits) from stat
	IsDir bool
	UID   int // numeric owner/group from stat (-1 if unknown)
	GID   int
	ACL   ACL
}

// ParseGetfacl parses the output of "getfacl [-i] file..." (with the
// commented header lines) into one FileInfo per file. Mode/IsDir are not
// filled in (getfacl does not report them).
func ParseGetfacl(out string) ([]FileInfo, error) {
	var res []FileInfo
	var cur *FileInfo
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			body := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			switch {
			case strings.HasPrefix(body, "file:"):
				res = append(res, FileInfo{Path: strings.TrimSpace(strings.TrimPrefix(body, "file:"))})
				cur = &res[len(res)-1]
			case strings.HasPrefix(body, "owner:") && cur != nil:
				cur.Owner = strings.TrimSpace(strings.TrimPrefix(body, "owner:"))
			case strings.HasPrefix(body, "group:") && cur != nil:
				cur.Group = strings.TrimSpace(strings.TrimPrefix(body, "group:"))
			}
			continue
		}
		if cur == nil {
			// headerless output (-q); synthesize a single file
			res = append(res, FileInfo{})
			cur = &res[len(res)-1]
		}
		e, err := ParseEntry(line)
		if err != nil {
			return nil, err
		}
		cur.ACL = append(cur.ACL, e)
	}
	return res, nil
}
