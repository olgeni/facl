// Package acl models FreeBSD NFSv4 ACLs as produced/consumed by getfacl(1)
// and setfacl(1), and provides the pieces needed to edit them in a way that
// mirrors the Windows "Advanced Security Settings" dialog: permission sets,
// "applies to" inheritance modes, trivial ACLs from a mode, NFSv4 inheritance
// computation and minimal setfacl edit scripts.
package acl

import (
	"fmt"
	"strconv"
	"strings"
)

// Tag is the NFSv4 ACL entry tag.
type Tag int

const (
	TagOwner    Tag = iota // owner@
	TagGroupObj            // group@
	TagEveryone            // everyone@
	TagUser                // user:<name>
	TagGroup               // group:<name>
)

func (t Tag) String() string {
	switch t {
	case TagOwner:
		return "owner@"
	case TagGroupObj:
		return "group@"
	case TagEveryone:
		return "everyone@"
	case TagUser:
		return "user"
	case TagGroup:
		return "group"
	}
	return "?"
}

// HasQualifier reports whether entries with this tag carry a user/group name.
func (t Tag) HasQualifier() bool { return t == TagUser || t == TagGroup }

// Perm is a bit set of NFSv4 access permissions. Bit order follows the
// getfacl(1) short form "rwxpDdaARWcCos".
type Perm uint16

const (
	ReadData        Perm = 1 << iota // r
	WriteData                        // w
	Execute                          // x
	AppendData                       // p
	DeleteChild                      // D
	Delete                           // d
	ReadAttributes                   // a
	WriteAttributes                  // A
	ReadXattr                        // R
	WriteXattr                       // W
	ReadACL                          // c
	WriteACL                         // C
	WriteOwner                       // o
	Synchronize                      // s
)

// NumPerms is the number of distinct permission bits.
const NumPerms = 14

// PermInfo describes one permission bit.
type PermInfo struct {
	Perm  Perm
	Short byte   // setfacl short form letter
	Long  string // setfacl long form name
	Label string // Windows-style label
}

// PermTable lists the permissions in getfacl short-form order.
var PermTable = [NumPerms]PermInfo{
	{ReadData, 'r', "read_data", "List folder / read data"},
	{WriteData, 'w', "write_data", "Create files / write data"},
	{Execute, 'x', "execute", "Traverse folder / execute file"},
	{AppendData, 'p', "append_data", "Create folders / append data"},
	{DeleteChild, 'D', "delete_child", "Delete subfolders and files"},
	{Delete, 'd', "delete", "Delete"},
	{ReadAttributes, 'a', "read_attributes", "Read attributes"},
	{WriteAttributes, 'A', "write_attributes", "Write attributes"},
	{ReadXattr, 'R', "read_xattr", "Read extended attributes"},
	{WriteXattr, 'W', "write_xattr", "Write extended attributes"},
	{ReadACL, 'c', "read_acl", "Read permissions"},
	{WriteACL, 'C', "write_acl", "Change permissions"},
	{WriteOwner, 'o', "write_owner", "Take ownership"},
	{Synchronize, 's', "synchronize", "Synchronize"},
}

// Permission sets as defined by setfacl(1), plus Windows-style basic sets.
const (
	FullSet   Perm = 1<<NumPerms - 1
	ModifySet Perm = FullSet &^ (WriteACL | WriteOwner)
	ReadSet   Perm = ReadData | ReadAttributes | ReadXattr | ReadACL
	WriteSet  Perm = WriteData | AppendData | WriteAttributes | WriteXattr
)

// Preset is a Windows-style "basic permission".
type Preset struct {
	Name  string
	Perms Perm
	Desc  string
}

// Presets are the basic permission sets, most permissive first.
var Presets = []Preset{
	{"Full control", FullSet, "full_set"},
	{"Modify", ModifySet, "modify_set (everything except change permissions / take ownership)"},
	{"Read & execute", ReadSet | Execute | Synchronize, "read_set + execute + synchronize"},
	{"Read", ReadSet | Synchronize, "read_set + synchronize"},
	{"Write", WriteSet, "write_set"},
}

// Summary returns the Windows-style name of a permission set ("Full control",
// "Modify", ..., "Special" or "None").
func Summary(p Perm) string {
	if p == 0 {
		return "None"
	}
	for _, ps := range Presets {
		if ps.Perms == p {
			return ps.Name
		}
	}
	return "Special"
}

// Short returns the fixed-width getfacl short form, e.g. "rwxp--aARWcCos".
func (p Perm) Short() string {
	var b [NumPerms]byte
	for i, pi := range PermTable {
		if p&pi.Perm != 0 {
			b[i] = pi.Short
		} else {
			b[i] = '-'
		}
	}
	return string(b[:])
}

// Long returns the slash-separated long form, e.g. "read_data/execute".
func (p Perm) Long() string {
	var parts []string
	for _, pi := range PermTable {
		if p&pi.Perm != 0 {
			parts = append(parts, pi.Long)
		}
	}
	return strings.Join(parts, "/")
}

// Flag is a bit set of NFSv4 inheritance flags, in getfacl order "fdinI".
type Flag uint8

const (
	FileInherit Flag = 1 << iota // f
	DirInherit                   // d
	InheritOnly                  // i
	NoPropagate                  // n
	Inherited                    // I
)

// NumFlags is the number of distinct flags.
const NumFlags = 5

// FlagInfo describes one inheritance flag.
type FlagInfo struct {
	Flag  Flag
	Short byte
	Long  string
}

// FlagTable lists the flags in getfacl short-form order.
var FlagTable = [NumFlags]FlagInfo{
	{FileInherit, 'f', "file_inherit"},
	{DirInherit, 'd', "dir_inherit"},
	{InheritOnly, 'i', "inherit_only"},
	{NoPropagate, 'n', "no_propagate"},
	{Inherited, 'I', "inherited"},
}

// InheritMask covers the flags that control inheritance (everything but I).
const InheritMask = FileInherit | DirInherit | InheritOnly | NoPropagate

// flagColumn is the column of each flag in getfacl's 7-column short form
// "fdinSFI" (S and F are NFSv4 audit flags, not used on FreeBSD).
var flagColumn = [NumFlags]int{0, 1, 2, 3, 6}

// Short returns the fixed-width getfacl short form, e.g. "fd-n--I".
func (f Flag) Short() string {
	var b [7]byte
	for i := range b {
		b[i] = '-'
	}
	for i, fi := range FlagTable {
		if f&fi.Flag != 0 {
			b[flagColumn[i]] = fi.Short
		}
	}
	return string(b[:])
}

// Long returns the slash-separated long form.
func (f Flag) Long() string {
	var parts []string
	for _, fi := range FlagTable {
		if f&fi.Flag != 0 {
			parts = append(parts, fi.Long)
		}
	}
	return strings.Join(parts, "/")
}

// AppliesTo is the Windows "Applies to" inheritance mode of a directory entry.
type AppliesTo int

const (
	ThisFolderOnly AppliesTo = iota
	ThisFolderSubfoldersFiles
	ThisFolderAndSubfolders
	ThisFolderAndFiles
	SubfoldersAndFilesOnly
	SubfoldersOnly
	FilesOnly
)

// NumAppliesTo is the number of AppliesTo values.
const NumAppliesTo = 7

var appliesToNames = [NumAppliesTo]string{
	"This folder only",
	"This folder, subfolders and files",
	"This folder and subfolders",
	"This folder and files",
	"Subfolders and files only",
	"Subfolders only",
	"Files only",
}

var appliesToFlags = [NumAppliesTo]Flag{
	0,
	FileInherit | DirInherit,
	DirInherit,
	FileInherit,
	FileInherit | DirInherit | InheritOnly,
	DirInherit | InheritOnly,
	FileInherit | InheritOnly,
}

func (a AppliesTo) String() string {
	if a < 0 || int(a) >= NumAppliesTo {
		return "?"
	}
	return appliesToNames[a]
}

// Flags returns the f/d/i flags for this mode.
func (a AppliesTo) Flags() Flag { return appliesToFlags[a] }

// AppliesToFromFlags maps f/d/i flags to an AppliesTo. Flags that are not a
// valid combination (inherit_only without file/dir inherit) map to
// ThisFolderOnly.
func AppliesToFromFlags(f Flag) AppliesTo {
	f &= FileInherit | DirInherit | InheritOnly
	for i, af := range appliesToFlags {
		if af == f {
			return AppliesTo(i)
		}
	}
	return ThisFolderOnly
}

// Entry is one NFSv4 ACL entry (ACE).
type Entry struct {
	Tag   Tag
	Name  string // user/group name (TagUser/TagGroup only); may be empty if unresolvable
	ID    int    // uid/gid (TagUser/TagGroup only); -1 if unknown
	Perms Perm
	Flags Flag
	Deny  bool
}

// NewEntry returns an allow entry with no permissions or flags.
func NewEntry(tag Tag) Entry { return Entry{Tag: tag, ID: -1} }

// Principal renders the tag and qualifier for display, e.g. "user:bob".
func (e Entry) Principal() string {
	if !e.Tag.HasQualifier() {
		return e.Tag.String()
	}
	return e.Tag.String() + ":" + e.qualifierName()
}

func (e Entry) qualifierName() string {
	if e.Name != "" {
		return e.Name
	}
	if e.ID >= 0 {
		return strconv.Itoa(e.ID)
	}
	return "?"
}

// qualifierSafe reports whether the name can be used verbatim in setfacl
// entry syntax (which splits on ':' and ',').
func qualifierSafe(name string) bool {
	return name != "" && !strings.ContainsAny(name, ":, \t\n#")
}

// Qualifier returns the qualifier used in setfacl syntax: the name when it
// is safe to use, otherwise the numeric id.
func (e Entry) Qualifier() string {
	if qualifierSafe(e.Name) {
		return e.Name
	}
	if e.ID >= 0 {
		return strconv.Itoa(e.ID)
	}
	return e.Name
}

// Type returns "allow" or "deny".
func (e Entry) Type() string {
	if e.Deny {
		return "deny"
	}
	return "allow"
}

// String renders the entry in setfacl(1) NFSv4 syntax using short-form
// permissions and flags, e.g. "user:bob:rwxp----------:fd-----:allow".
func (e Entry) String() string {
	var sb strings.Builder
	sb.WriteString(e.Tag.String())
	if e.Tag.HasQualifier() {
		sb.WriteByte(':')
		sb.WriteString(e.Qualifier())
	}
	sb.WriteByte(':')
	sb.WriteString(e.Perms.Short())
	sb.WriteByte(':')
	sb.WriteString(e.Flags.Short())
	sb.WriteByte(':')
	sb.WriteString(e.Type())
	return sb.String()
}

// Verbose renders the entry with long-form permissions and flags.
func (e Entry) Verbose() string {
	var sb strings.Builder
	sb.WriteString(e.Principal())
	sb.WriteByte(':')
	sb.WriteString(e.Perms.Long())
	sb.WriteByte(':')
	sb.WriteString(e.Flags.Long())
	sb.WriteByte(':')
	sb.WriteString(e.Type())
	return sb.String()
}

// SamePrincipal reports whether two entries refer to the same principal.
func (e Entry) SamePrincipal(o Entry) bool {
	if e.Tag != o.Tag {
		return false
	}
	if !e.Tag.HasQualifier() {
		return true
	}
	if e.ID >= 0 && o.ID >= 0 {
		return e.ID == o.ID
	}
	return e.Name == o.Name
}

// Equal reports whether two entries are identical for ACL purposes.
func (e Entry) Equal(o Entry) bool {
	return e.SamePrincipal(o) && e.Perms == o.Perms && e.Flags == o.Flags && e.Deny == o.Deny
}

// AppliesTo returns the Windows-style inheritance mode of the entry.
func (e Entry) AppliesTo() AppliesTo { return AppliesToFromFlags(e.Flags) }

// SetAppliesTo sets the f/d/i flags from an AppliesTo, keeping n and I.
func (e *Entry) SetAppliesTo(a AppliesTo) {
	e.Flags = e.Flags&^(FileInherit|DirInherit|InheritOnly) | a.Flags()
}

// IsInheritable reports whether the entry has file_inherit or dir_inherit.
func (e Entry) IsInheritable() bool { return e.Flags&(FileInherit|DirInherit) != 0 }

// ACL is an ordered list of entries.
type ACL []Entry

// Clone returns a copy of the ACL.
func (a ACL) Clone() ACL {
	if a == nil {
		return nil
	}
	c := make(ACL, len(a))
	copy(c, a)
	return c
}

// String renders the ACL as a comma-separated setfacl entry list.
func (a ACL) String() string {
	parts := make([]string, len(a))
	for i, e := range a {
		parts[i] = e.String()
	}
	return strings.Join(parts, ",")
}

// Lines renders one entry per line, right-aligned like getfacl does.
func (a ACL) Lines() string {
	var sb strings.Builder
	for _, e := range a {
		p := e.Principal()
		fmt.Fprintf(&sb, "%18s:%s:%s:%s\n", p, e.Perms.Short(), e.Flags.Short(), e.Type())
	}
	return sb.String()
}

// Equal reports whether two ACLs are entry-wise equal.
func (a ACL) Equal(b ACL) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// The FreeBSD kernel's ACL size limits. An NFSv4 ACL may hold up to
// ACL_MAX_ENTRIES (<sys/acl.h>) entries in memory, but both ZFS and UFS
// refuse to set one that chmod(2) could not rewrite: it may split every entry
// in two and append the six canonical ones, so acl_cnt*2+6 must not exceed
// ACL_MAX_ENTRIES (zfs_freebsd_setacl, ufs_setacl; the kernel returns ENOSPC).
const (
	KernelMaxEntries = 254                        // ACL_MAX_ENTRIES
	MaxEntries       = (KernelMaxEntries - 6) / 2 // 124: the most setfacl can set
)

// Validate reports problems that would make setfacl/the kernel reject the ACL.
func (a ACL) Validate(isDir bool) error {
	if len(a) == 0 {
		return fmt.Errorf("an NFSv4 ACL must contain at least one entry")
	}
	if len(a) > MaxEntries {
		return fmt.Errorf("%d entries: FreeBSD accepts at most %d per NFSv4 ACL (ACL_MAX_ENTRIES is %d and chmod(2) needs room to split every entry and add the six canonical ones; setfacl would fail with ENOSPC)", len(a), MaxEntries, KernelMaxEntries)
	}
	for i, e := range a {
		if e.Tag.HasQualifier() && e.Name == "" && e.ID < 0 {
			return fmt.Errorf("entry %d: missing user/group qualifier", i)
		}
		if !isDir && e.Flags&InheritMask != 0 {
			return fmt.Errorf("entry %d: inheritance flags can only be set on directories", i)
		}
		if e.Flags&InheritOnly != 0 && e.Flags&(FileInherit|DirInherit) == 0 {
			return fmt.Errorf("entry %d: inherit_only requires file_inherit or dir_inherit", i)
		}
		if e.Flags&NoPropagate != 0 && e.Flags&(FileInherit|DirInherit) == 0 {
			return fmt.Errorf("entry %d: no_propagate requires file_inherit or dir_inherit", i)
		}
	}
	return nil
}
