package ui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/olgeni/facl/acl"
)

// editorAction is what the editor asks the root model to do after a key.
type editorAction int

const (
	actNone editorAction = iota
	actOK
	actCancel
	actPickPrincipal
)

type rowKind int

const (
	rowPrincipal rowKind = iota
	rowType
	rowApplies
	rowNoPropagate
	rowInherited
	rowPerm // 14 of these
	rowButtons
)

type editorRow struct {
	kind rowKind
	idx  int // for rowPerm: index into acl.PermTable
}

// editor is the Windows-style "Permission Entry" dialog.
type editor struct {
	props acl.FSProps
	fresh bool // new entry whose principal has not been chosen yet

	// screen geometry recorded by View for mouse support
	rowLine            []int // screen line of each row (-1 if not shown)
	basicX0, basicX1   int   // x range of the basic-permissions column
	advX0, advX1       int   // x range of the advanced-permissions column
	okX0, okX1         int   // x range of the OK button
	cancelX0, cancelX1 int   // x range of the Cancel button
	allowX1            int   // x where the "Deny" radio starts (type row)
	path               string
	isDir              bool
	entry              acl.Entry
	rows               []editorRow
	cursor             int
	col                int // 0 = basic/OK, 1 = advanced/Cancel
	width              int
	height             int
	errMsg             string
}

func newEditor(path string, isDir bool, e acl.Entry, width, height int) *editor {
	// props (inheritance semantics of the file system) may be set by the
	// caller to get advice about what children will actually inherit.
	ed := &editor{path: path, isDir: isDir, entry: e, width: width, height: height, col: 1}
	ed.rows = append(ed.rows, editorRow{kind: rowPrincipal}, editorRow{kind: rowType})
	if isDir {
		ed.rows = append(ed.rows, editorRow{kind: rowApplies}, editorRow{kind: rowNoPropagate})
	}
	ed.rows = append(ed.rows, editorRow{kind: rowInherited})
	for i := 0; i < acl.NumPerms; i++ {
		ed.rows = append(ed.rows, editorRow{kind: rowPerm, idx: i})
	}
	ed.rows = append(ed.rows, editorRow{kind: rowButtons})
	return ed
}

func (ed *editor) setSize(w, h int) { ed.width, ed.height = w, h }

// SetPrincipal replaces the principal part of the entry.
func (ed *editor) SetPrincipal(p acl.Entry) {
	ed.entry.Tag, ed.entry.Name, ed.entry.ID = p.Tag, p.Name, p.ID
}

func (ed *editor) row() editorRow { return ed.rows[ed.cursor] }

func (ed *editor) Update(msg tea.Msg) editorAction {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return actNone
	}
	ed.errMsg = ""
	switch km.String() {
	case "esc", "q":
		return actCancel
	case "ctrl+s", "f10":
		return ed.confirm()
	case "up", "k":
		ed.move(-1)
	case "down", "j":
		ed.move(1)
	case "tab":
		ed.nextSection(1)
	case "shift+tab":
		ed.nextSection(-1)
	case "home":
		ed.cursor = 0
	case "end":
		ed.cursor = len(ed.rows) - 1
	case "left", "h":
		ed.horizontal(-1)
	case "right", "l":
		ed.horizontal(1)
	case " ", "enter":
		return ed.activate()
	}
	return actNone
}

func (ed *editor) move(d int) {
	n := ed.cursor + d
	if n < 0 || n >= len(ed.rows) {
		return
	}
	ed.cursor = n
	r := ed.row()
	// basic column only exists for the first len(Presets) permission rows
	if r.kind == rowPerm && ed.col == 0 && r.idx >= len(acl.Presets) {
		ed.col = 1
	}
}

// nextSection jumps between the header fields, the permission grid and the buttons.
func (ed *editor) nextSection(d int) {
	cur := ed.row().kind
	for i := ed.cursor + d; i >= 0 && i < len(ed.rows); i += d {
		k := ed.rows[i].kind
		if (k == rowPerm) != (cur == rowPerm) || (k == rowButtons) != (cur == rowButtons) {
			// entering the perm grid from below: land on the first row
			if k == rowPerm && d < 0 {
				for i > 0 && ed.rows[i-1].kind == rowPerm {
					i--
				}
			}
			ed.cursor = i
			return
		}
		if k != rowPerm && k != rowButtons && cur != rowPerm && cur != rowButtons {
			continue
		}
	}
	if d > 0 {
		ed.cursor = len(ed.rows) - 1
	} else {
		ed.cursor = 0
	}
}

func (ed *editor) horizontal(d int) {
	switch ed.row().kind {
	case rowType:
		ed.entry.Deny = !ed.entry.Deny
	case rowApplies:
		a := int(ed.entry.AppliesTo()) + d
		a = (a%acl.NumAppliesTo + acl.NumAppliesTo) % acl.NumAppliesTo
		ed.entry.SetAppliesTo(acl.AppliesTo(a))
	case rowPerm:
		if d < 0 && ed.row().idx < len(acl.Presets) {
			ed.col = 0
		} else if d > 0 {
			ed.col = 1
		}
	case rowButtons:
		if d < 0 {
			ed.col = 0
		} else {
			ed.col = 1
		}
	case rowNoPropagate, rowInherited:
		ed.toggleFlagRow()
	}
}

func (ed *editor) toggleFlagRow() {
	switch ed.row().kind {
	case rowNoPropagate:
		ed.entry.Flags ^= acl.NoPropagate
	case rowInherited:
		ed.entry.Flags ^= acl.Inherited
	}
}

func (ed *editor) activate() editorAction {
	switch ed.row().kind {
	case rowPrincipal:
		return actPickPrincipal
	case rowType:
		ed.entry.Deny = !ed.entry.Deny
	case rowApplies:
		ed.horizontal(1)
	case rowNoPropagate, rowInherited:
		ed.toggleFlagRow()
	case rowPerm:
		if ed.col == 0 {
			ps := acl.Presets[ed.row().idx].Perms
			if ed.entry.Perms&ps == ps {
				ed.entry.Perms &^= ps
			} else {
				ed.entry.Perms |= ps
			}
		} else {
			ed.entry.Perms ^= acl.PermTable[ed.row().idx].Perm
		}
	case rowButtons:
		if ed.col == 0 {
			return ed.confirm()
		}
		return actCancel
	}
	return actNone
}

func (ed *editor) confirm() editorAction {
	if ed.entry.Tag.HasQualifier() && ed.entry.Name == "" && ed.entry.ID < 0 {
		ed.errMsg = "Select a principal first"
		return actNone
	}
	if !ed.isDir {
		ed.entry.Flags &= acl.Inherited
	}
	if err := (acl.ACL{ed.entry}).Validate(ed.isDir); err != nil {
		ed.errMsg = err.Error()
		return actNone
	}
	return actOK
}

func (ed *editor) principalLabel() string {
	e := ed.entry
	if !e.Tag.HasQualifier() {
		switch e.Tag {
		case acl.TagOwner:
			return "owner@  (the file's owner)"
		case acl.TagGroupObj:
			return "group@  (the file's owning group)"
		case acl.TagEveryone:
			return "everyone@  (literally everyone, owner included)"
		}
	}
	if e.Name == "" && e.ID < 0 {
		return "<none selected>"
	}
	idKind := "uid"
	if e.Tag == acl.TagGroup {
		idKind = "gid"
	}
	if e.ID >= 0 {
		return fmt.Sprintf("%s  (%s %d)", e.Principal(), idKind, e.ID)
	}
	return e.Principal()
}

func checkbox(on bool) string {
	if on {
		return "[x]"
	}
	return "[ ]"
}

func radio(on bool) string {
	if on {
		return "(•)"
	}
	return "( )"
}

func (ed *editor) View() string {
	var b strings.Builder
	title := "Permission Entry for " + fitLeft(ed.path, max(ed.width, 20)-23)
	b.WriteString(styleTitle.Width(max(ed.width, 20)).Render(title) + "\n\n")

	focus := func(r rowKind) bool { return ed.row().kind == r }
	mark := func(on bool) string {
		if on {
			return styleFocus.Render("▸ ")
		}
		return "  "
	}
	label := func(s string) string { return styleLabel.Render(fmt.Sprintf("%-12s", s)) }
	lineOf := func() int { return strings.Count(b.String(), "\n") }
	ed.rowLine = make([]int, len(ed.rows))
	for i := range ed.rowLine {
		ed.rowLine[i] = -1
	}
	record := func(kind rowKind, idx int) {
		for i, r := range ed.rows {
			if r.kind == kind && (kind != rowPerm || r.idx == idx) {
				ed.rowLine[i] = lineOf()
			}
		}
	}

	// Principal
	record(rowPrincipal, 0)
	b.WriteString(mark(focus(rowPrincipal)) + label("Principal:") + styleValue.Render(ed.principalLabel()))
	if focus(rowPrincipal) {
		b.WriteString(styleMuted.Render("   (enter to select)"))
	}
	b.WriteString("\n")
	// Type
	allow, deny := radio(!ed.entry.Deny)+" Allow", radio(ed.entry.Deny)+" Deny"
	if ed.entry.Deny {
		deny = styleDeny.Render(deny)
	} else {
		allow = styleAllow.Render(allow)
	}
	record(rowType, 0)
	ed.allowX1 = 2 + 12 + lipgloss.Width(allow) + 1
	b.WriteString(mark(focus(rowType)) + label("Type:") + allow + "   " + deny + "\n")
	if ed.isDir {
		record(rowApplies, 0)
		b.WriteString(mark(focus(rowApplies)) + label("Applies to:") + "◂ " + styleValue.Render(ed.entry.AppliesTo().String()) + " ▸" +
			styleMuted.Render("  flags: "+ed.entry.Flags.Short()) + "\n")
		if note := ed.inheritNote(); note != "" {
			b.WriteString("              " + styleWarn.Render(fit(note, ed.width-15)) + "\n")
		}
		record(rowNoPropagate, 0)
		b.WriteString(mark(focus(rowNoPropagate)) + label("") + checkbox(ed.entry.Flags&acl.NoPropagate != 0) +
			" " + noPropagateLabel(ed.width) + styleMuted.Render(" (no_propagate)") + "\n")
	}
	record(rowInherited, 0)
	b.WriteString(mark(focus(rowInherited)) + label("") + checkbox(ed.entry.Flags&acl.Inherited != 0) +
		" Inherited from parent" + styleMuted.Render(" (I flag, informational)") + "\n\n")

	// Permission grid: the basic column only needs room for "[x] Read & execute",
	// the advanced one for "[x] Traverse folder / execute file".
	leftW, rightW := 22, 36
	if ed.width < 100 {
		rightW = 32
	}
	b.WriteString("  " + fit("", 12) + styleHeader.Render("Basic permissions") + strings.Repeat(" ", leftW-len("Basic permissions")) +
		styleHeader.Render("Advanced permissions") + "\n")
	ed.basicX0, ed.basicX1 = 2+12, 2+12+leftW-2
	ed.advX0, ed.advX1 = 2+12+leftW, 2+12+leftW+rightW
	for i, pi := range acl.PermTable {
		record(rowPerm, i)
		onRow := ed.row().kind == rowPerm && ed.row().idx == i
		left := strings.Repeat(" ", leftW)
		if i < len(acl.Presets) {
			ps := acl.Presets[i]
			on := ed.entry.Perms&ps.Perms == ps.Perms
			txt := checkbox(on) + " " + ps.Name
			if onRow && ed.col == 0 {
				txt = styleSelected.Render(fit(txt, leftW-2))
			} else {
				txt = fit(txt, leftW-2)
			}
			left = txt + "  "
		}
		right := checkbox(ed.entry.Perms&pi.Perm != 0) + " " + pi.Label
		detail := styleMuted.Render(fmt.Sprintf("  %c %s", pi.Short, pi.Long))
		if onRow && ed.col == 1 {
			right = styleSelected.Render(fit(right, rightW))
		} else {
			right = fit(right, rightW)
		}
		b.WriteString(mark(onRow) + fit("", 12) + left + right + detail + "\n")
	}

	// Entry preview
	b.WriteString("\n  " + styleLabel.Render("Entry:      ") + ed.entry.String() + "\n")
	b.WriteString("  " + styleLabel.Render("Access:     ") + acl.Summary(ed.entry.Perms))
	if long := ed.entry.Perms.Long(); long != "" {
		b.WriteString(styleMuted.Render(" — " + long))
	}
	b.WriteString("\n\n")

	// Buttons
	okB, cancelB := styleButton.Render("OK"), styleButton.Render("Cancel")
	if focus(rowButtons) {
		if ed.col == 0 {
			okB = styleButtonOn.Render("OK")
		} else {
			cancelB = styleButtonOn.Render("Cancel")
		}
	}
	record(rowButtons, 0)
	ed.okX0, ed.okX1 = 2+12, 2+12+lipgloss.Width(okB)
	ed.cancelX0, ed.cancelX1 = ed.okX1+2, ed.okX1+2+lipgloss.Width(cancelB)
	b.WriteString(mark(focus(rowButtons)) + fit("", 12) + okB + "  " + cancelB + "\n")
	if ed.errMsg != "" {
		b.WriteString("\n  " + styleErr.Render(ed.errMsg) + "\n")
	}
	b.WriteString("\n" + helpLine("↑↓/tab", "move", "←→", "column / value", "space", "toggle", "ctrl+s", "OK", "esc/q", "cancel"))
	return lipgloss.NewStyle().MaxWidth(ed.width).Render(b.String())
}

// noPropagateLabel is the Windows wording for the n flag, shortened on
// narrow terminals so it does not get clipped.
func noPropagateLabel(width int) string {
	if width < 100 {
		return "Only apply within this container"
	}
	return "Only apply these permissions to objects and/or containers within this container"
}

// inheritNote warns when the file system will not inherit the entry as
// written (aclinherit=restricted strips write_acl/write_owner; UFS never
// inherits owner@/group@/everyone@ entries).
func (ed *editor) inheritNote() string {
	e := ed.entry
	if !ed.isDir || e.Flags&(acl.FileInherit|acl.DirInherit) == 0 {
		return ""
	}
	switch {
	case !ed.props.ZFS && ed.props.Inherit == acl.InheritGeneric && !e.Tag.HasQualifier():
		return "⚠ UFS does not inherit owner@/group@/everyone@ entries: children will not get this entry"
	case !ed.props.ZFS && ed.props.Inherit == acl.InheritGeneric && !e.Deny && e.Perms&(acl.WriteACL|acl.WriteOwner|acl.WriteAttributes|acl.WriteXattr) != 0:
		return "⚠ UFS strips write_acl/write_owner/write_attributes/write_xattr from inherited allow entries"
	case ed.props.ZFS && ed.props.Inherit == acl.InheritRestricted && !e.Deny && e.Perms&(acl.WriteACL|acl.WriteOwner) != 0:
		return "⚠ aclinherit=restricted: children will inherit this entry without write_acl/write_owner"
	case ed.props.ZFS && ed.props.Inherit == acl.InheritNoAllow && !e.Deny:
		return "⚠ aclinherit=noallow: allow entries are not inherited"
	case ed.props.ZFS && ed.props.Inherit == acl.InheritDiscard:
		return "⚠ aclinherit=discard: nothing is inherited on this file system"
	}
	return ""
}

// Mouse maps a mouse event onto the same actions the keys trigger. View must
// have run at least once (it records the row geometry).
func (ed *editor) Mouse(msg tea.MouseMsg) editorAction {
	switch {
	case msg.Button == tea.MouseButtonWheelUp:
		ed.move(-1)
		return actNone
	case msg.Button == tea.MouseButtonWheelDown:
		ed.move(1)
		return actNone
	case msg.Button != tea.MouseButtonLeft || msg.Action != tea.MouseActionPress:
		return actNone
	}
	row := -1
	for i, ln := range ed.rowLine {
		if ln == msg.Y {
			row = i
		}
	}
	if row < 0 {
		return actNone
	}
	ed.errMsg = ""
	ed.cursor = row
	r := ed.row()
	switch r.kind {
	case rowPerm:
		if msg.X < ed.advX0 && r.idx < len(acl.Presets) {
			ed.col = 0
		} else {
			ed.col = 1
		}
		return ed.activate()
	case rowButtons:
		switch {
		case msg.X >= ed.okX0 && msg.X < ed.okX1:
			ed.col = 0
			return ed.confirm()
		case msg.X >= ed.cancelX0 && msg.X < ed.cancelX1:
			ed.col = 1
			return actCancel
		}
		return actNone
	case rowType:
		ed.entry.Deny = msg.X >= ed.allowX1
		return actNone
	case rowApplies:
		if msg.X <= 2+12+1 { // the ◂
			ed.horizontal(-1)
		} else {
			ed.horizontal(1)
		}
		return actNone
	}
	return ed.activate()
}
