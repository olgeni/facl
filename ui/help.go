package ui

import "strings"

const helpText = `facl — NFSv4 ACL editor (getfacl/setfacl front-end)

Think of the main screen as the Windows "Advanced Security Settings" dialog:
each row is one ACL entry (ACE); order matters — NFSv4 ACLs are evaluated
top to bottom and the first matching entry decides.

Main screen
  ↑/↓ j/k        move            enter / e     edit entry
  a              add entry       d / x / del   remove entry
  K / J          move entry up / down (shift+↑/↓ also works)
  u              undo last change
  b              reset to the trivial ACL implied by the mode (like setfacl -b)
  i              inheritance: convert inherited entries to explicit, or drop them
  A / ctrl+s     apply (choose scope, preview the setfacl commands, confirm)
  E              effective access: what a given user or group can do here
                 (evaluated against the ACL as currently edited)
  y / p          yank the ACL as edited / paste it (also across facl runs:
                 the register is ~/.local/state/facl/yank.acl, usable with
                 setfacl -b -M FILE from a shell)
  Y / P          save the ACL as a named template / pick a template to paste
  D              drift audit (directories): list descendants whose inherited
                 entries are not what propagation of the tree's ACLs would give
                 (someone ran setfacl/chmod below, or the tree was copied in);
                 enter on the report fixes it by propagating
  o              change owner and/or group (Windows "Owner: Change"); on a
                 directory you are asked whether to also change all descendants
  c              chmod preview: what chmod(2) to a given mode would leave of
                 the ACL on this file system (aclmode) — enter takes it as edit
  f              with several paths on the command line: list the selected
                 objects and whether their current ACL matches the edited one
  r              reload from disk (discards pending changes)
  m              toggle mouse support (also: facl -mouse): click a row to
                 select it, click it again to edit, wheel scrolls; in the
                 editor click checkboxes/radios/OK/Cancel; hold shift to
                 select text while the mouse is on
  ?              this help            q/esc/^C     quit
  ctrl+z         suspend (fg to come back)

Permission Entry editor
  Principal      owner@, group@, everyone@, user:NAME, group:NAME
  Type           Allow / Deny
  Applies to     maps to NFSv4 inheritance flags (directories only):
                   This folder only                      (no flags)
                   This folder, subfolders and files     f d
                   This folder and subfolders            d
                   This folder and files                 f
                   Subfolders and files only             f d i
                   Subfolders only                       d i
                   Files only                            f i
  "Only apply … within this container"  = no_propagate (n)
  Basic permissions (Windows-style sets): Full control = full_set,
    Modify = modify_set, Read & execute = read_set+x+s, Read = read_set+s,
    Write = write_set. Advanced permissions are the 14 NFSv4 bits.

chmod and aclmode (ZFS)
  chmod(2) and the ACL are not independent: what chmod does to a non-trivial
  ACL is governed by the dataset's aclmode property. discard (the default)
  throws the ACL away and leaves the trivial ACL for the new mode — every
  user:/group: entry is lost; groupmask keeps them but limits allow entries
  to the group bits of the new mode; passthrough keeps them and only
  regenerates owner@/group@/everyone@; restricted makes chmod fail (EPERM)
  on non-trivial ACLs. UFS behaves like discard. facl warns in the header
  when aclmode=discard, and the plan preview shows the mode ZFS will derive
  from the new ACL (it recomputes the mode bits from the ACL on setfacl).

Several paths (facl a b c…)
  The ACL of the first path is loaded and edited; applying sets it on every
  path. Regular files get it without inheritance flags (inherit-only entries
  are dropped for them). A path inside another selected directory is set
  exactly as edited, not as the outer directory's propagation would have it.

Apply scopes (directories)
  This folder only       one setfacl run on this path.
  Propagate              also refreshes the inherited (I) entries of every
                         descendant using NFSv4/ZFS inheritance rules;
                         explicit entries on descendants are kept.
  Replace                every descendant gets exactly "inherited entries +
                         trivial entries from its own mode"; explicit entries
                         on descendants are dropped (Windows "Replace all
                         child object permission entries").
  Symlinks inside the tree are never followed or modified.
  What children inherit follows the file system: on ZFS the dataset's
  aclinherit (restricted strips write_acl/write_owner from inherited allow
  entries; passthrough keeps everything; noallow/discard) and aclmode
  properties are read with zfs(8) and shown in the header; on UFS with
  nfsv4acls the generic kernel rules apply (owner@/group@/everyone@ are not
  inherited, write bits are stripped). The entry editor warns when an entry
  will not be inherited as written.
  On an NFSv4 client mount the *server* does the inheritance and facl cannot
  see its settings: it assumes ZFS aclinherit=restricted aclmode=discard
  unless started with -fs (e.g. -fs zfs:passthrough,groupmask or -fs ufs).
  NFS does not carry the inherited (I) flag, so inherited entries look
  explicit, the audit (a) is unavailable, and propagate only recognises
  inherited entries that still match what the parent propagates; root is
  mapped to nobody by the server unless exported with -maproot=root (the
  pre-flight warns); delete_child is dropped from file entries.

Everything is applied with setfacl -x/-a edits computed by diffing the old
and new ACL, so each file is rewritten atomically and exactly as previewed.
`

// keymap is the compact key reference shown by h.
type keyDesc struct{ key, desc string }

var keymapSections = []struct {
	title string
	keys  []keyDesc
}{
	{"Main screen", []keyDesc{
		{"↑/↓ j/k", "move"},
		{"pgup/pgdn", "page"},
		{"home/end g/G", "first / last"},
		{"enter / e", "edit entry"},
		{"a", "add entry"},
		{"d / x / del", "remove entry"},
		{"K / J", "move entry up / down"},
		{"u", "undo"},
		{"b", "trivial ACL (setfacl -b)"},
		{"i", "inheritance menu"},
		{"A / ctrl+s", "apply"},
		{"o", "owner / group"},
		{"y / p", "yank / paste ACL"},
		{"Y / P", "save / pick template"},
		{"E", "effective access"},
		{"c", "chmod preview"},
		{"D", "drift audit (dirs)"},
		{"f", "list selected paths"},
		{"m", "toggle mouse"},
		{"r", "reload from disk"},
		{"h", "this key map"},
		{"?", "full help"},
		{"ctrl+z", "suspend"},
		{"q / esc / ctrl+c", "quit"},
	}},
	{"Entry editor", []keyDesc{
		{"↑/↓", "move"},
		{"tab / shift+tab", "jump section"},
		{"←/→", "column or value"},
		{"space / enter", "toggle / activate"},
		{"ctrl+s / f10", "OK"},
		{"esc / q", "cancel"},
	}},
	{"Other screens", []keyDesc{
		{"↑/↓", "scroll"},
		{"enter", "confirm / act"},
		{"esc / q", "back"},
	}},
}

// keymapView renders the key map in aligned columns: two side by side when
// width allows, one otherwise.
func keymapView(width int) string {
	const kw, dw = 15, 26
	col := kw + 1 + dw
	cols := 1
	if width >= 2*col+6 {
		cols = 2
	}
	var b strings.Builder
	for si, sec := range keymapSections {
		if si > 0 {
			b.WriteString("\n")
		}
		b.WriteString(styleHeader.Render(sec.title) + "\n")
		rows := (len(sec.keys) + cols - 1) / cols
		for r := 0; r < rows; r++ {
			line := " "
			for c := 0; c < cols; c++ {
				i := c*rows + r
				if i >= len(sec.keys) {
					break
				}
				k := sec.keys[i]
				line += " " + styleHelpKey.Render(fit(k.key, kw)) + " " + fit(k.desc, dw)
				if c < cols-1 {
					line += "  "
				}
			}
			b.WriteString(strings.TrimRight(line, " ") + "\n")
		}
	}
	return b.String()
}
