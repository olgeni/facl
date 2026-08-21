package acl

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
)

// Principal is a user or group known to the system.
type Principal struct {
	Tag  Tag // TagUser or TagGroup
	Name string
	ID   int
}

// String renders the principal in setfacl tag:name form.
func (p Principal) String() string { return p.Tag.String() + ":" + p.Name }

// Users returns the system's users (via getent, falling back to
// /etc/passwd), sorted by name.
func Users() []Principal {
	return enumerate(TagUser, "passwd", "/etc/passwd")
}

// Groups returns the system's groups, sorted by name.
func Groups() []Principal {
	return enumerate(TagGroup, "group", "/etc/group")
}

func enumerate(tag Tag, db, file string) []Principal {
	var text string
	if out, err := exec.Command("getent", db).Output(); err == nil {
		text = string(out)
	} else if b, err := os.ReadFile(file); err == nil {
		text = string(b)
	}
	seen := map[string]bool{}
	var res []Principal
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 3 || seen[f[0]] {
			continue
		}
		id, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		seen[f[0]] = true
		res = append(res, Principal{Tag: tag, Name: f[0], ID: id})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res
}

// Resolve fills in the missing half (name or id) of a user/group entry
// using the system databases. It is best-effort: unknown names/ids are left
// as they are.
func Resolve(e *Entry) {
	if !e.Tag.HasQualifier() {
		return
	}
	switch e.Tag {
	case TagUser:
		if e.Name != "" && e.ID < 0 {
			if u, err := user.Lookup(e.Name); err == nil {
				e.ID, _ = strconv.Atoi(u.Uid)
			}
		} else if e.Name == "" && e.ID >= 0 {
			if u, err := user.LookupId(strconv.Itoa(e.ID)); err == nil {
				e.Name = u.Username
			}
		}
	case TagGroup:
		if e.Name != "" && e.ID < 0 {
			if g, err := user.LookupGroup(e.Name); err == nil {
				e.ID, _ = strconv.Atoi(g.Gid)
			}
		} else if e.Name == "" && e.ID >= 0 {
			if g, err := user.LookupGroupId(strconv.Itoa(e.ID)); err == nil {
				e.Name = g.Name
			}
		}
	}
}

// ParsePrincipal parses a principal spec as typed by a user: "owner@",
// "group@", "everyone@", "user:NAME", "u:NAME", "group:NAME", "g:NAME",
// "user:UID", "group:GID". The returned entry has no permissions/flags.
func ParsePrincipal(s string) (Entry, error) {
	s = strings.TrimSpace(s)
	switch s {
	case "owner@", "group@", "everyone@":
		t, _ := ParseTag(s)
		return NewEntry(t), nil
	}
	tagStr, qual, ok := strings.Cut(s, ":")
	if !ok {
		return Entry{}, fmt.Errorf("principal must be owner@, group@, everyone@, user:NAME or group:NAME")
	}
	tag, err := ParseTag(tagStr)
	if err != nil || !tag.HasQualifier() {
		return Entry{}, fmt.Errorf("principal must be owner@, group@, everyone@, user:NAME or group:NAME")
	}
	qual = strings.TrimSpace(qual)
	if qual == "" {
		return Entry{}, fmt.Errorf("missing %s name", tag)
	}
	e := NewEntry(tag)
	if id, err := strconv.Atoi(qual); err == nil {
		e.ID = id
	} else {
		e.Name = qual
	}
	Resolve(&e)
	if e.Name == "" && e.ID < 0 {
		return Entry{}, fmt.Errorf("unknown %s %q", tag, qual)
	}
	if e.Name != "" && e.ID < 0 {
		return Entry{}, fmt.Errorf("unknown %s %q", tag, qual)
	}
	return e, nil
}
