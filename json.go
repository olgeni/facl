package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/olgeni/facl/acl"
)

// JSON output for the reporting modes (-n, -effective, -audit). One document
// per invocation; field names are stable and documented in facl(1).

type jsonFS struct {
	ZFS        bool   `json:"zfs"`
	ACLInherit string `json:"aclinherit"`
	ACLMode    string `json:"aclmode,omitempty"`
	NFS        bool   `json:"nfs,omitempty"`     // NFS client mount: the server applies the semantics above
	Assumed    bool   `json:"assumed,omitempty"` // the semantics were assumed, not detected (NFS without -fs)
}

type jsonEntry struct {
	Tag   string   `json:"tag"` // owner@, group@, everyone@, user, group
	Name  string   `json:"name,omitempty"`
	ID    *int     `json:"id,omitempty"`
	Perms string   `json:"perms"`      // setfacl short letters, e.g. "rwxpDdaARWcCos"
	Flags string   `json:"flags"`      // setfacl short letters, e.g. "fd"
	Type  string   `json:"type"`       // allow or deny
	Text  string   `json:"text"`       // full setfacl(1) form of the entry
	Perm  []string `json:"perm_names"` // long permission names
	Flag  []string `json:"flag_names"` // long flag names
}

type jsonFile struct {
	Path  string      `json:"path"`
	Type  string      `json:"type"` // file or directory
	Mode  string      `json:"mode"` // octal permission bits
	Owner string      `json:"owner"`
	Group string      `json:"group"`
	UID   int         `json:"uid"`
	GID   int         `json:"gid"`
	ACL   []jsonEntry `json:"acl"`
}

type jsonListing struct {
	FS    jsonFS     `json:"filesystem"`
	Files []jsonFile `json:"files"`
}

type jsonIdentity struct {
	Label string `json:"label"`
	UID   *int   `json:"uid,omitempty"`
	GIDs  []int  `json:"gids"`
}

type jsonPermResult struct {
	Perm    string `json:"perm"`
	Short   string `json:"short"`
	Verdict string `json:"verdict"` // allowed, denied, implied, superuser, not granted
	Granted bool   `json:"granted"`
	Entry   *int   `json:"entry,omitempty"` // index of the deciding entry in acl
	Text    string `json:"entry_text,omitempty"`
}

type jsonEffective struct {
	Path        string           `json:"path"`
	Identity    jsonIdentity     `json:"identity"`
	Granted     string           `json:"granted"` // short letters
	Summary     string           `json:"summary"`
	Permissions []jsonPermResult `json:"permissions"`
	ACL         []jsonEntry      `json:"acl"`
}

type jsonEffectiveDoc struct {
	FS    jsonFS          `json:"filesystem"`
	Files []jsonEffective `json:"files"`
}

type jsonDrift struct {
	Path       string      `json:"path"`
	Type       string      `json:"type"`
	OrderOnly  bool        `json:"order_only"`
	Has        []jsonEntry `json:"has"`
	ShouldHave []jsonEntry `json:"should_have"`
}

type jsonAudit struct {
	Root     string      `json:"root"`
	Examined int         `json:"examined"`
	Clean    bool        `json:"clean"`
	Drifts   []jsonDrift `json:"drifts"`
	Skipped  []string    `json:"skipped"`
	Errors   []string    `json:"errors"`
}

type jsonAuditDoc struct {
	FS      jsonFS      `json:"filesystem"`
	Reports []jsonAudit `json:"reports"`
}

func toJSONFS(p acl.FSProps) jsonFS {
	j := jsonFS{ZFS: p.ZFS, ACLInherit: p.Inherit.String(), NFS: p.NFS, Assumed: p.Assumed}
	if p.ZFS {
		j.ACLMode = p.Mode.String()
	}
	return j
}

func toJSONEntry(e acl.Entry) jsonEntry {
	j := jsonEntry{
		Tag:   e.Tag.String(),
		Perms: compact(e.Perms.Short()),
		Flags: compact(e.Flags.Short()),
		Type:  e.Type(),
		Text:  e.String(),
		Perm:  names(e.Perms.Long()),
		Flag:  names(e.Flags.Long()),
	}
	if e.Tag.HasQualifier() {
		j.Name = e.Name
		if e.ID >= 0 {
			id := e.ID
			j.ID = &id
		}
	}
	return j
}

func toJSONACL(a acl.ACL) []jsonEntry {
	out := make([]jsonEntry, len(a))
	for i, e := range a {
		out[i] = toJSONEntry(e)
	}
	return out
}

func toJSONFile(fi *acl.FileInfo) jsonFile {
	return jsonFile{
		Path:  fi.Path,
		Type:  kind(fi),
		Mode:  fmt.Sprintf("%04o", fi.Mode.Perm()),
		Owner: fi.Owner,
		Group: fi.Group,
		UID:   fi.UID,
		GID:   fi.GID,
		ACL:   toJSONACL(fi.ACL),
	}
}

func toJSONEffective(fi *acl.FileInfo, id acl.Identity, implied acl.Perm) jsonEffective {
	res := acl.EffectiveAccess(fi.ACL, fi.UID, fi.GID, id, implied)
	j := jsonEffective{
		Path:     fi.Path,
		Identity: jsonIdentity{Label: id.Label, GIDs: nonNil(id.GIDs)},
		Granted:  compact(res.Granted().Short()),
		Summary:  acl.Summary(res.Granted()),
		ACL:      toJSONACL(fi.ACL),
	}
	if id.UID >= 0 {
		uid := id.UID
		j.Identity.UID = &uid
	}
	for i, r := range res {
		pi := acl.PermTable[i]
		pr := jsonPermResult{
			Perm:    pi.Long,
			Short:   string(pi.Short),
			Verdict: verdictName(r.Verdict),
			Granted: r.Verdict.Granted(),
		}
		if r.Entry >= 0 && r.Entry < len(fi.ACL) {
			n := r.Entry
			pr.Entry = &n
			pr.Text = fi.ACL[n].String()
		}
		j.Permissions = append(j.Permissions, pr)
	}
	return j
}

func toJSONAudit(r *acl.AuditReport) jsonAudit {
	j := jsonAudit{
		Root:     r.Root,
		Examined: r.Examined,
		Clean:    r.Clean(),
		Drifts:   []jsonDrift{},
		Skipped:  nonNil(r.Skipped),
		Errors:   []string{},
	}
	for _, e := range r.Errors {
		j.Errors = append(j.Errors, e.Error())
	}
	for _, d := range r.Drifts {
		t := "file"
		if d.IsDir {
			t = "directory"
		}
		j.Drifts = append(j.Drifts, jsonDrift{
			Path:       d.Path,
			Type:       t,
			OrderOnly:  d.OrderOnly,
			Has:        toJSONACL(d.Have),
			ShouldHave: toJSONACL(d.Want),
		})
	}
	return j
}

// verdictName is the machine-readable form of a Verdict.
func verdictName(v acl.Verdict) string {
	switch v {
	case acl.Allowed:
		return "allowed"
	case acl.Denied:
		return "denied"
	case acl.Implied:
		return "implied"
	case acl.Privileged:
		return "superuser"
	}
	return "not granted"
}

// compact drops the '-' placeholders of the fixed-width short forms.
func compact(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// names splits a slash-separated long form into a list (empty → []).
func names(s string) []string {
	if s == "" {
		return []string{}
	}
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
