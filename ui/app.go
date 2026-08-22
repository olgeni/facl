package ui

import (
	"fmt"
	"os"
	"os/user"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"

	"github.com/olgeni/facl/acl"
)

type screen int

const (
	scrMain screen = iota
	scrEditor
	scrForm
	scrPlan
	scrBusy
	scrResult
	scrHelp
	scrEffective
	scrFiles
	scrChmod
	scrAudit
	scrKeys
	scrPicker // filterable list (principal, identity, owner, group, template)
)

type (
	loadedMsg struct {
		infos []acl.FileInfo
		props acl.FSProps
		err   error
	}
	planBuiltMsg struct {
		plan *acl.Plan
		err  error
	}
	appliedMsg struct {
		errs  []error
		files int
	}
	principalsMsg struct{ users, groups []acl.Principal }
	auditMsg      struct {
		rep *acl.AuditReport
		err error
	}
	progressTickMsg struct{}
)

// progress is shared between the busy screen and the worker goroutine.
type progress struct {
	n, total atomic.Int64
	path     atomic.Value // string
}

func (p *progress) set(n int, path string) {
	p.n.Store(int64(n))
	p.path.Store(path)
}

func (p *progress) String() string {
	n, total := p.n.Load(), p.total.Load()
	if n == 0 && total == 0 {
		return ""
	}
	path, _ := p.path.Load().(string)
	switch {
	case total > 0:
		return fmt.Sprintf("%d/%d", n, total)
	case path != "":
		return fmt.Sprintf("%d paths examined — %s", n, path)
	}
	return fmt.Sprintf("%d paths examined", n)
}

func progressTick() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return progressTickMsg{} })
}

// Model is the root bubbletea model.
type Model struct {
	path    string          // first (primary) target
	paths   []string        // all targets
	fs      *acl.FSProps    // -fs override (nil: detect)
	targets []*acl.FileInfo // loaded targets, same order as paths
	info    *acl.FileInfo   // the primary target (targets[0])
	props   acl.FSProps     // inheritance semantics of the file system
	cur     acl.ACL
	history []acl.ACL
	cursor  int
	offset  int
	width   int
	height  int

	scr     screen
	prevScr screen
	status  string
	errMsg  string

	editor       *editor
	editIndex    int // index being edited, or -1 when adding
	editInsertAt int

	// list picker (see picker.go)
	pk      *picker
	pkDone  func(m *Model, value string) tea.Cmd
	pkAbort func(m *Model)

	form     *form
	onForm   func(m *Model) tea.Cmd
	onAbort  func(m *Model)
	formVals struct {
		str   string
		num   int
		yes   bool
		scope int
	}

	users, groups  []acl.Principal
	principalsDone bool

	effID  acl.Identity
	effRes acl.Results

	chmodACL  acl.ACL // result of the last chmod preview
	chmodMode os.FileMode

	audit *acl.AuditReport

	prog *progress // live progress for the busy screen

	mouse    bool // mouse reporting enabled
	tableTop int  // screen line of the first ACL row (recorded by mainView)

	newUID, newGID int  // pending ownership change (-1 = keep)
	chownRecursive bool // ...also for all descendants

	plan     *acl.Plan
	scope    acl.Scope
	vp       viewport.Model
	busyMsg  string
	result   []string
	quitting bool
}

// New returns the root model for one or more paths. With several paths,
// the ACL of the first one is edited and applied to all of them.
func New(paths ...string) *Model {
	if len(paths) == 0 {
		paths = []string{"."}
	}
	return &Model{path: paths[0], paths: paths, width: 80, height: 24, editIndex: -1, newUID: -1, newGID: -1}
}

// label names the selection: the primary path, plus "(+N more)".
func (m *Model) label() string {
	if len(m.paths) > 1 {
		return fmt.Sprintf("%s (+%d more)", m.path, len(m.paths)-1)
	}
	return m.path
}

// anyDir reports whether any target is a directory.
func (m *Model) anyDir() bool {
	for _, t := range m.targets {
		if t.IsDir {
			return true
		}
	}
	return false
}

// differing counts the targets whose ACL differs from the primary one.
func (m *Model) differing() int {
	n := 0
	for _, t := range m.targets[1:] {
		if !t.ACL.Equal(m.info.ACL) {
			n++
		}
	}
	return n
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.load(), loadPrincipals())
}

func (m *Model) load() tea.Cmd {
	paths := m.paths
	return func() tea.Msg {
		infos, err := acl.LoadMany(paths)
		var props acl.FSProps
		if err == nil {
			props = acl.ResolveProps(paths[0], m.fs)
		}
		return loadedMsg{infos, props, err}
	}
}

func loadPrincipals() tea.Cmd {
	return func() tea.Msg { return principalsMsg{acl.Users(), acl.Groups()} }
}

func (m *Model) modified() bool { return m.aclModified() || m.ownerModified() }

func (m *Model) aclModified() bool   { return m.info != nil && !m.cur.Equal(m.info.ACL) }
func (m *Model) ownerModified() bool { return m.newUID >= 0 || m.newGID >= 0 }

func (m *Model) push() {
	m.history = append(m.history, m.cur.Clone())
	if len(m.history) > 200 {
		m.history = m.history[1:]
	}
}

func (m *Model) setStatus(s string) { m.status, m.errMsg = s, "" }
func (m *Model) setError(s string)  { m.errMsg, m.status = s, "" }

func (m *Model) listHeight() int { return max(3, m.height-13) }

func (m *Model) clampCursor() {
	if m.cursor >= len(m.cur) {
		m.cursor = len(m.cur) - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	h := m.listHeight()
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+h {
		m.offset = m.cursor - h + 1
	}
	if m.offset < 0 {
		m.offset = 0
	}
}

// openForm switches to a huh form; done runs on completion, abort on esc.
// openPicker shows a filterable list; done gets the chosen value.
func (m *Model) openPicker(title, desc string, items []pickItem, initial string, done func(m *Model, value string) tea.Cmd, abort func(m *Model)) tea.Cmd {
	m.pk = newPicker(title, desc, items, initial, m.width, m.height)
	m.pkDone, m.pkAbort = done, abort
	m.prevScr, m.scr = m.scr, scrPicker
	return nil
}

func (m *Model) userItems(prefix bool) []pickItem {
	var items []pickItem
	for _, u := range m.users {
		if prefix {
			items = append(items, pickItem{fmt.Sprintf("user:%-20s (uid %d)", u.Name, u.ID), "user:" + u.Name})
		} else {
			items = append(items, pickItem{fmt.Sprintf("%-26s (uid %d)", u.Name, u.ID), u.Name})
		}
	}
	return items
}

func (m *Model) groupItems(prefix bool) []pickItem {
	var items []pickItem
	for _, g := range m.groups {
		if prefix {
			items = append(items, pickItem{fmt.Sprintf("group:%-19s (gid %d)", g.Name, g.ID), "group:" + g.Name})
		} else {
			items = append(items, pickItem{fmt.Sprintf("%-26s (gid %d)", g.Name, g.ID), g.Name})
		}
	}
	return items
}

func (m *Model) openForm(f *form, done func(m *Model) tea.Cmd, abort func(m *Model)) tea.Cmd {
	m.form = f
	m.form.resize(min(m.width, 110))
	m.onForm, m.onAbort = done, abort
	m.prevScr, m.scr = m.scr, scrForm
	return m.form.Init()
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.vp.Width, m.vp.Height = m.width, max(3, m.height-8)
		if m.editor != nil {
			m.editor.setSize(m.width, m.height)
		}
		if m.pk != nil {
			m.pk.setSize(m.width, m.height)
		}
		if m.form != nil {
			m.form.resize(min(m.width, 110))
		}
		m.clampCursor()
		return m, nil
	case loadedMsg:
		if msg.err != nil {
			if m.info == nil {
				m.errMsg = msg.err.Error()
				m.quitting = true
				return m, tea.Quit
			}
			m.setError(msg.err.Error())
			m.scr = scrMain
			return m, nil
		}
		m.targets = m.targets[:0]
		for i := range msg.infos {
			m.targets = append(m.targets, &msg.infos[i])
		}
		m.info = m.targets[0]
		m.props = msg.props
		m.cur = m.info.ACL.Clone()
		m.history = nil
		m.newUID, m.newGID, m.chownRecursive = -1, -1, false
		m.clampCursor()
		m.scr = scrMain
		return m, nil
	case principalsMsg:
		m.users, m.groups, m.principalsDone = msg.users, msg.groups, true
		return m, nil
	case progressTickMsg:
		if m.scr == scrBusy {
			return m, progressTick()
		}
		return m, nil
	case auditMsg:
		if msg.err != nil {
			m.setError(msg.err.Error())
			m.scr = scrMain
			return m, nil
		}
		m.audit = msg.rep
		m.vp.SetContent(m.auditText())
		m.vp.GotoTop()
		m.scr = scrAudit
		return m, nil
	case planBuiltMsg:
		if msg.err != nil {
			m.setError(msg.err.Error())
			m.scr = scrMain
			return m, nil
		}
		m.plan = msg.plan
		m.vp.SetContent(m.planText())
		m.vp.GotoTop()
		m.scr = scrPlan
		return m, nil
	case appliedMsg:
		m.result = nil
		if len(msg.errs) == 0 {
			m.result = append(m.result, styleOK.Render(fmt.Sprintf("✓ %d change(s) applied.", msg.files)))
		} else {
			m.result = append(m.result, styleErr.Render(fmt.Sprintf("%d error(s) while applying (%d change(s) attempted):", len(msg.errs), msg.files)))
			for _, e := range msg.errs {
				m.result = append(m.result, "  "+e.Error())
			}
		}
		m.vp.SetContent(strings.Join(m.result, "\n"))
		m.vp.GotoTop()
		m.scr = scrResult
		return m, nil
	case tea.ResumeMsg:
		// back from ^Z: the terminal was restored by bubbletea; just repaint
		return m, nil
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "ctrl+z":
			// raw mode swallows SIGTSTP; ask bubbletea to suspend us properly
			// (it restores the terminal, stops the process, and re-enters
			// raw mode on fg, delivering ResumeMsg)
			return m, tea.Suspend
		}
	}

	switch m.scr {
	case scrMain:
		return m.updateMain(msg)
	case scrEditor:
		return m.updateEditor(msg)
	case scrForm:
		return m.updateForm(msg)
	case scrPicker:
		switch m.pk.Update(msg) {
		case pickDone:
			m.scr = m.prevScr
			return m, m.pkDone(m, m.pk.Value())
		case pickCancel:
			m.scr = m.prevScr
			if m.pkAbort != nil {
				m.pkAbort(m)
			}
		}
		return m, nil
	case scrPlan:
		return m.updatePlan(msg)
	case scrResult:
		if _, ok := msg.(tea.KeyMsg); ok {
			m.scr = scrBusy
			m.busyMsg = "Reloading…"
			return m, m.load()
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case scrHelp, scrKeys:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q", "?", "h", "enter":
				m.scr = m.prevScr
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case scrEffective:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q":
				m.scr = scrMain
				return m, nil
			case "E", "enter", "e":
				return m, m.pickIdentity()
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case scrFiles:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q", "f", "enter":
				m.scr = scrMain
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case scrAudit:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q":
				m.scr = scrMain
				return m, nil
			case "enter", "D":
				if m.audit == nil || m.audit.Clean() {
					m.scr = scrMain
					return m, nil
				}
				m.scope = acl.ScopePropagate
				m.plan = m.audit.Plan
				m.vp.SetContent(m.planText())
				m.vp.GotoTop()
				m.scr = scrPlan
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case scrChmod:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q":
				m.scr = scrMain
				return m, nil
			case "c":
				return m, m.askChmod()
			case "enter":
				if m.chmodACL != nil {
					m.push()
					m.cur = m.chmodACL.Clone()
					m.clampCursor()
					m.setStatus(fmt.Sprintf("ACL replaced by the chmod %04o result — not applied yet (A to apply, u to undo)", m.chmodMode))
				}
				m.scr = scrMain
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	}
	return m, nil
}

// mouseMain handles mouse events on the main screen: wheel scrolls the
// selection, a click selects a row, a click on the selected row edits it.
func (m *Model) mouseMain(mm tea.MouseMsg) (tea.Model, tea.Cmd) {
	switch {
	case mm.Button == tea.MouseButtonWheelUp:
		m.cursor -= 3
	case mm.Button == tea.MouseButtonWheelDown:
		m.cursor += 3
	case mm.Button == tea.MouseButtonLeft && mm.Action == tea.MouseActionPress:
		idx := m.offset + mm.Y - m.tableTop
		if mm.Y < m.tableTop || idx < 0 || idx >= len(m.cur) || idx >= m.offset+m.listHeight() {
			return m, nil
		}
		if idx == m.cursor {
			return m.updateMain(tea.KeyMsg{Type: tea.KeyEnter})
		}
		m.cursor = idx
	}
	m.clampCursor()
	return m, nil
}

// auditText renders the drift report.
func (m *Model) auditText() string {
	r := m.audit
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", styleLabel.Render("Root:"), r.Root)
	fmt.Fprintf(&b, "%s %s\n", styleLabel.Render("Inheritance:"), m.props.String())
	if r.Clean() {
		b.WriteString(styleOK.Render("✓ "+r.Summary()) + "\n")
	} else {
		b.WriteString(styleWarn.Render("⚠ "+r.Summary()) + "\n")
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&b, "%s\n", styleMuted.Render(fmt.Sprintf("%d symlink(s) skipped", len(r.Skipped))))
	}
	for _, e := range r.Errors {
		b.WriteString(styleWarn.Render("warning: "+e.Error()) + "\n")
	}
	b.WriteString("\n")
	for i, d := range r.Drifts {
		kind := "file"
		if d.IsDir {
			kind = "dir"
		}
		what := "inherited entries differ"
		if d.OrderOnly {
			what = "ordering only (explicit entries placed before inherited ones)"
		}
		fmt.Fprintf(&b, "%s %s  %s\n", styleFocus.Render(fmt.Sprintf("[%d/%d]", i+1, len(r.Drifts))), fitLeft(d.Path, m.width-40), styleMuted.Render(kind+", "+what))
		if !d.OrderOnly {
			b.WriteString("      " + styleMuted.Render("has:") + "\n")
			if len(d.Have) == 0 {
				b.WriteString("          " + styleMuted.Render("(no inherited entries)") + "\n")
			}
			for _, e := range d.Have {
				b.WriteString("          " + styleDeny.Render(e.String()) + "\n")
			}
			b.WriteString("      " + styleMuted.Render("should have:") + "\n")
			for _, e := range d.Want {
				b.WriteString("          " + styleAllow.Render(e.String()) + "\n")
			}
		}
	}
	if !r.Clean() {
		b.WriteString("\n" + styleMuted.Render("enter: fix — propagate the current ACL (explicit entries on descendants are kept); esc: back") + "\n")
	}
	return b.String()
}

// saveTemplate stores the current (edited) ACL under name.
func (m *Model) saveTemplate(name string) {
	path, err := acl.SaveTemplate(name, m.cur, m.info)
	if err != nil {
		m.setError(err.Error())
		return
	}
	if name == acl.YankName {
		m.setStatus(fmt.Sprintf("Yanked %d entries to %s (p to paste elsewhere)", len(m.cur), path))
	} else {
		m.setStatus(fmt.Sprintf("Saved %d entries as template %q (%s)", len(m.cur), name, path))
	}
}

// pasteTemplate replaces the current edit with a saved ACL.
func (m *Model) pasteTemplate(name string) {
	t, err := acl.LoadTemplate(name)
	if err != nil {
		if name == acl.YankName {
			m.setStatus("Nothing yanked yet (y yanks the current ACL)")
		} else {
			m.setError(err.Error())
		}
		return
	}
	a := t.Entries
	note := ""
	if !m.anyDir() {
		if f := acl.ForFile(a, m.info.Mode); !f.Equal(a) {
			a = f
			note = " (inheritance flags dropped for a file)"
		}
	}
	if a.Equal(m.cur) {
		m.setStatus("Template " + name + " is identical to the current ACL")
		return
	}
	m.push()
	m.cur = a.Clone()
	m.clampCursor()
	what := "yank register"
	if name != acl.YankName {
		what = "template " + name
	}
	m.setStatus(fmt.Sprintf("Pasted %d entries from the %s%s — not applied yet (A to apply, u to undo)", len(a), what, note))
}

// busy switches to the busy screen with a live progress display and runs
// work; the returned progress state is what work should update.
func (m *Model) busy(msg string, work func(p *progress) tea.Msg) tea.Cmd {
	m.scr = scrBusy
	m.busyMsg = msg
	m.prog = &progress{}
	p := m.prog
	return tea.Batch(func() tea.Msg { return work(p) }, progressTick())
}

// pickOwner runs the owner → group → (recursive?) questions.
func (m *Model) pickOwner() tea.Cmd {
	items := append([]pickItem{
		{"(keep current owner: " + m.info.Owner + ")", keepValue},
		{"» type a user manually (NAME or UID)…", manualPrincipal},
	}, m.userItems(false)...)
	return m.openPicker("Change owner", "Changing the owner to another user requires root.", items, keepValue, func(m *Model, v string) tea.Cmd {
		if v == manualPrincipal {
			m.formVals.str = ""
			return m.openForm(manualNameForm("Owner (user name or uid)", acl.LookupUID, &m.formVals.str), func(m *Model) tea.Cmd {
				return m.ownerChosen(m.formVals.str)
			}, func(m *Model) { m.scr = scrMain })
		}
		if v == keepValue {
			return m.ownerChosen("")
		}
		return m.ownerChosen(v)
	}, func(m *Model) { m.scr = scrMain })
}

func (m *Model) ownerChosen(name string) tea.Cmd {
	uid := -1
	if name != "" {
		id, err := acl.LookupUID(name)
		if err != nil {
			m.scr = scrMain
			m.setError(err.Error())
			return nil
		}
		uid = id
	}
	items := append([]pickItem{
		{"(keep current group: " + m.info.Group + ")", keepValue},
		{"» type a group manually (NAME or GID)…", manualPrincipal},
	}, m.groupItems(false)...)
	return m.openPicker("Change group", "Without root you can only pick one of your own groups.", items, keepValue, func(m *Model, v string) tea.Cmd {
		if v == manualPrincipal {
			m.formVals.str = ""
			return m.openForm(manualNameForm("Group (name or gid)", acl.LookupGID, &m.formVals.str), func(m *Model) tea.Cmd {
				return m.groupChosen(uid, m.formVals.str)
			}, func(m *Model) { m.scr = scrMain })
		}
		if v == keepValue {
			return m.groupChosen(uid, "")
		}
		return m.groupChosen(uid, v)
	}, func(m *Model) { m.scr = scrMain })
}

func (m *Model) groupChosen(uid int, name string) tea.Cmd {
	gid := -1
	if name != "" {
		id, err := acl.LookupGID(name)
		if err != nil {
			m.scr = scrMain
			m.setError(err.Error())
			return nil
		}
		gid = id
	}
	// same as now → no change
	if uid == m.info.UID {
		uid = -1
	}
	if gid == m.info.GID {
		gid = -1
	}
	m.newUID, m.newGID, m.chownRecursive = uid, gid, false
	m.scr = scrMain
	if uid < 0 && gid < 0 {
		m.setStatus("Ownership unchanged")
		return nil
	}
	if !m.anyDir() {
		m.setStatus("Ownership change pending — press A to apply")
		return nil
	}
	m.formVals.yes = false
	return m.openForm(confirmForm("Replace owner on subcontainers and objects?",
		"Also change the ownership of everything below (symlinks are not followed).", &m.formVals.yes), func(m *Model) tea.Cmd {
		m.chownRecursive = m.formVals.yes
		m.scr = scrMain
		m.setStatus("Ownership change pending — press A to apply")
		return nil
	}, func(m *Model) {
		m.scr = scrMain
		m.setStatus("Ownership change pending (this object only) — press A to apply")
	})
}

// ownerLabel renders "name" or "name → new" for the header.
func (m *Model) ownerLabel() (owner, group string) {
	owner, group = styleValue.Render(m.info.Owner), styleValue.Render(m.info.Group)
	if m.newUID >= 0 {
		owner += styleWarn.Render(" → " + principalName(acl.TagUser, m.newUID))
	}
	if m.newGID >= 0 {
		group += styleWarn.Render(" → " + principalName(acl.TagGroup, m.newGID))
	}
	if m.ownerModified() && m.chownRecursive {
		group += styleWarn.Render(" (and all descendants)")
	}
	return
}

func principalName(tag acl.Tag, id int) string {
	e := acl.Entry{Tag: tag, ID: id}
	acl.Resolve(&e)
	if e.Name != "" {
		return e.Name
	}
	return fmt.Sprint(id)
}

// askChmod opens the mode prompt for the chmod preview.
func (m *Model) askChmod() tea.Cmd {
	m.formVals.str = ""
	cur := fmt.Sprintf("%04o (%s)", m.info.Mode.Perm(), m.info.Mode.Perm().String()[1:])
	back := func(m *Model) {
		if m.chmodACL == nil {
			m.scr = scrMain
		} else {
			m.scr = scrChmod
		}
	}
	return m.openForm(chmodForm(cur, m.info.Mode, m.anyDir(), &m.formVals.str), func(m *Model) tea.Cmd {
		mode, err := acl.ParseMode(m.formVals.str, m.info.Mode, m.info.IsDir)
		if err != nil {
			m.scr = scrMain
			m.setError(err.Error())
			return nil
		}
		m.showChmod(mode)
		return nil
	}, back)
}

// showChmod renders what chmod(2) to mode would leave behind.
func (m *Model) showChmod(mode os.FileMode) {
	var b strings.Builder
	res, err := acl.Chmod(m.cur, mode, m.info.IsDir, m.props)
	m.chmodMode = mode
	fmt.Fprintf(&b, "%s %s  %s\n", styleLabel.Render("chmod"), styleValue.Render(fmt.Sprintf("%04o (%s)", mode, mode.Perm().String()[1:])), styleMuted.Render(m.props.String()))
	b.WriteString(styleMuted.Render(acl.ChmodDescribe(m.props)) + "\n")
	if m.modified() {
		b.WriteString(styleWarn.Render("Computed from the edited ACL (pending changes included).") + "\n")
	}
	b.WriteString("\n")
	if err != nil {
		m.chmodACL = nil
		b.WriteString(styleErr.Render("✗ "+err.Error()) + "\n")
		m.vp.SetContent(b.String())
		m.vp.GotoTop()
		m.scr = scrChmod
		return
	}
	m.chmodACL = res
	lost := 0
	for _, e := range m.cur {
		if e.Tag.HasQualifier() {
			found := false
			for _, r := range res {
				if r.SamePrincipal(e) {
					found = true
				}
			}
			if !found {
				lost++
			}
		}
	}
	fmt.Fprintf(&b, "%s\n", styleHeader.Render("ACL after chmod"))
	for _, line := range strings.Split(strings.TrimRight(res.Lines(), "\n"), "\n") {
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("\n")
	if lost > 0 {
		b.WriteString(styleWarn.Render(fmt.Sprintf("⚠ %d user/group entries would be lost.", lost)) + "\n")
	} else if res.Equal(m.cur) {
		b.WriteString(styleOK.Render("✓ No change to the ACL.") + "\n")
	} else {
		b.WriteString(styleOK.Render("✓ User/group entries are kept.") + "\n")
	}
	fmt.Fprintf(&b, "%s %04o\n", styleLabel.Render("Mode derived from that ACL:"), acl.DerivedMode(res, m.info.UID, m.info.GID, m.props))
	b.WriteString("\n" + styleMuted.Render("enter: take this ACL as the current edit (then A to apply, or u to undo) · c: another mode · esc: back") + "\n")
	m.vp.SetContent(b.String())
	m.vp.GotoTop()
	m.scr = scrChmod
}

// filesText lists the selected targets and whether their current ACL is
// the one being edited.
func (m *Model) filesText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d objects selected. The ACL being edited was loaded from the first one; applying sets it on all of them\n", len(m.targets))
	b.WriteString("(regular files get it without inheritance flags; inherit-only entries are dropped for them).\n\n")
	for i, t := range m.targets {
		kind := "file"
		if t.IsDir {
			kind = "dir "
		}
		state := styleOK.Render("same ACL")
		if i == 0 {
			state = styleMuted.Render("(edited)")
		} else if !t.ACL.Equal(m.info.ACL) {
			state = styleWarn.Render("differs ")
		}
		fmt.Fprintf(&b, "%s %s %s %04o  %s\n", styleFocus.Render(fmt.Sprintf("%3d", i)), kind, state, t.Mode.Perm(), fitLeft(t.Path, m.width-26))
		if i > 0 && !t.ACL.Equal(m.info.ACL) {
			for _, line := range strings.Split(strings.TrimRight(t.ACL.Lines(), "\n"), "\n") {
				b.WriteString("          " + styleMuted.Render(line) + "\n")
			}
		}
	}
	return b.String()
}

func (m *Model) updateMain(msg tea.Msg) (tea.Model, tea.Cmd) {
	if mm, ok := msg.(tea.MouseMsg); ok && m.info != nil {
		return m.mouseMain(mm)
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok || m.info == nil {
		return m, nil
	}
	switch k.String() {
	case "q", "esc":
		if m.modified() {
			return m, m.openForm(confirmForm("Discard unsaved changes?", "The ACL has pending edits that were not applied.", &m.formVals.yes),
				func(m *Model) tea.Cmd {
					if m.formVals.yes {
						m.quitting = true
						return tea.Quit
					}
					m.scr = scrMain
					return nil
				}, nil)
		}
		m.quitting = true
		return m, tea.Quit
	case "?", "f1":
		m.vp.SetContent(helpText)
		m.vp.GotoTop()
		m.prevScr, m.scr = scrMain, scrHelp
	case "h":
		m.vp.SetContent(keymapView(m.width))
		m.vp.GotoTop()
		m.prevScr, m.scr = scrMain, scrKeys
	case "up", "k":
		m.cursor--
	case "down", "j":
		m.cursor++
	case "pgup":
		m.cursor -= m.listHeight()
	case "pgdown":
		m.cursor += m.listHeight()
	case "home", "g":
		m.cursor = 0
	case "end", "G":
		m.cursor = len(m.cur) - 1
	case "enter", "e":
		if len(m.cur) == 0 {
			return m, nil
		}
		m.editIndex = m.cursor
		m.editor = newEditor(m.label(), m.anyDir(), m.cur[m.cursor], m.width, m.height)
		m.editor.props = m.props
		m.scr = scrEditor
	case "a":
		if len(m.cur) >= acl.MaxEntries {
			m.setError(fmt.Sprintf("The ACL already has %d entries, the most the kernel accepts", acl.MaxEntries))
			return m, nil
		}
		m.editIndex = -1
		m.editInsertAt = min(m.cursor+1, len(m.cur))
		e := acl.NewEntry(acl.TagEveryone)
		e.Perms = acl.ReadSet | acl.Synchronize
		if m.anyDir() {
			e.SetAppliesTo(acl.ThisFolderSubfoldersFiles)
		}
		m.editor = newEditor(m.label(), m.anyDir(), e, m.width, m.height)
		m.editor.props = m.props
		m.editor.fresh = true // no principal chosen yet: esc in the picker abandons the add
		m.scr = scrEditor
		return m, m.pickPrincipal()
	case "d", "x", "delete":
		if len(m.cur) <= 1 {
			m.setError("Cannot remove the last entry: an NFSv4 ACL must have at least one entry.")
			return m, nil
		}
		m.push()
		removed := m.cur[m.cursor]
		m.cur = append(m.cur[:m.cursor], m.cur[m.cursor+1:]...)
		m.setStatus("Removed " + removed.Principal() + " (u to undo)")
	case "K", "shift+up":
		if m.cursor > 0 {
			m.push()
			m.cur[m.cursor], m.cur[m.cursor-1] = m.cur[m.cursor-1], m.cur[m.cursor]
			m.cursor--
		}
	case "J", "shift+down":
		if m.cursor < len(m.cur)-1 {
			m.push()
			m.cur[m.cursor], m.cur[m.cursor+1] = m.cur[m.cursor+1], m.cur[m.cursor]
			m.cursor++
		}
	case "u":
		if n := len(m.history); n > 0 {
			m.cur = m.history[n-1]
			m.history = m.history[:n-1]
			m.setStatus("Undone")
		} else {
			m.setStatus("Nothing to undo")
		}
	case "b":
		m.push()
		m.cur = acl.TrivialFromMode(m.info.Mode)
		m.setStatus(fmt.Sprintf("Reset to the trivial ACL for mode %04o (like setfacl -b) — not applied yet", m.info.Mode.Perm()))
	case "i":
		inh, _ := acl.SplitInherited(m.cur)
		if len(inh) == 0 {
			m.setStatus("No inherited (I) entries in this ACL")
			return m, nil
		}
		m.formVals.num = 1
		return m, m.openForm(inheritanceForm(len(inh), &m.formVals.num), func(m *Model) tea.Cmd {
			m.scr = scrMain
			switch m.formVals.num {
			case 1:
				m.push()
				for i := range m.cur {
					m.cur[i].Flags &^= acl.Inherited
				}
				m.setStatus("Inherited entries converted to explicit entries")
			case 2:
				_, explicit := acl.SplitInherited(m.cur)
				if len(explicit) == 0 {
					m.setError("That would leave an empty ACL; convert instead.")
					return nil
				}
				m.push()
				m.cur = explicit
				m.setStatus("Inherited entries removed")
			}
			return nil
		}, nil)
	case "r":
		if m.modified() {
			return m, m.openForm(confirmForm("Reload and discard pending changes?", "", &m.formVals.yes),
				func(m *Model) tea.Cmd {
					if m.formVals.yes {
						m.scr = scrBusy
						m.busyMsg = "Reloading…"
						return m.load()
					}
					m.scr = scrMain
					return nil
				}, nil)
		}
		m.scr = scrBusy
		m.busyMsg = "Reloading…"
		return m, m.load()
	case "A", "ctrl+s":
		return m, m.startApply()
	case "E":
		return m, m.pickIdentity()
	case "c":
		return m, m.askChmod()
	case "o":
		return m, m.pickOwner()
	case "m":
		m.mouse = !m.mouse
		if m.mouse {
			m.setStatus("Mouse on: click a row to select, click it again to edit, wheel scrolls (hold shift to select text)")
			return m, tea.EnableMouseCellMotion
		}
		m.setStatus("Mouse off")
		return m, tea.DisableMouse
	case "D":
		if !m.info.IsDir {
			m.setStatus("Drift audit only makes sense on a directory")
			return m, nil
		}
		if m.aclModified() {
			m.setStatus("Apply or undo the pending ACL changes first: the audit checks the tree against the ACL on disk")
			return m, nil
		}
		info, props := m.info, m.props
		return m, m.busy("Auditing inheritance under "+m.path+"…", func(p *progress) tea.Msg {
			rep, err := acl.AuditProgress(info, props, p.set)
			return auditMsg{rep, err}
		})
	case "y":
		m.saveTemplate(acl.YankName)
	case "Y":
		m.formVals.str = ""
		return m, m.openForm(templateNameForm(&m.formVals.str), func(m *Model) tea.Cmd {
			m.scr = scrMain
			m.saveTemplate(m.formVals.str)
			return nil
		}, func(m *Model) { m.scr = scrMain })
	case "p":
		m.pasteTemplate(acl.YankName)
	case "P":
		ts, err := acl.ListTemplates()
		if err != nil {
			m.setError(err.Error())
			return m, nil
		}
		if len(ts) == 0 {
			m.setStatus("No templates yet: y yanks the current ACL, Y saves it under a name")
			return m, nil
		}
		var items []pickItem
		for _, t := range ts {
			desc := fmt.Sprintf("%d entries", len(t.Entries))
			if t.From != "" {
				desc += ", from " + t.From
			}
			if !t.Saved.IsZero() {
				desc += ", " + t.Saved.Format("2006-01-02 15:04")
			}
			items = append(items, pickItem{fmt.Sprintf("%-16s %s", t.Name, desc), t.Name})
		}
		return m, m.openPicker("Paste template", "The ACL replaces the current edit (undo with u); files get it without inheritance flags.", items, "", func(m *Model, v string) tea.Cmd {
			m.scr = scrMain
			m.pasteTemplate(v)
			return nil
		}, func(m *Model) { m.scr = scrMain })
	case "f":
		if len(m.targets) > 1 {
			m.vp.SetContent(m.filesText())
			m.vp.GotoTop()
			m.scr = scrFiles
		}
	}
	m.clampCursor()
	return m, nil
}

// pickIdentity opens the user/group picker for the Effective Access screen.
func (m *Model) pickIdentity() tea.Cmd {
	if m.formVals.str == "" || m.formVals.str == manualPrincipal {
		m.formVals.str = m.effID.Label
	}
	back := func(m *Model) {
		if m.effRes == (acl.Results{}) {
			m.scr = scrMain
		} else {
			m.scr = scrEffective
		}
	}
	items := append([]pickItem{{"» type a user or group manually (user:NAME, group:NAME, user:UID, group:GID)…", manualPrincipal}}, m.userItems(true)...)
	items = append(items, m.groupItems(true)...)
	return m.openPicker("Effective access for…", "A user is evaluated with all of its groups; a group as a member of that group only.", items, m.formVals.str, func(m *Model, v string) tea.Cmd {
		if v == manualPrincipal {
			m.formVals.str = ""
			return m.openForm(manualIdentityForm(&m.formVals.str), func(m *Model) tea.Cmd {
				m.showEffective(m.formVals.str)
				return nil
			}, back)
		}
		m.formVals.str = v
		m.showEffective(v)
		return nil
	}, back)
}

// showEffective evaluates the current (edited) ACL for spec and shows it.
func (m *Model) showEffective(spec string) {
	id, err := acl.IdentityFor(spec)
	if err != nil {
		m.scr = scrMain
		m.setError(err.Error())
		return
	}
	m.effID = id
	m.effRes = acl.EffectiveAccess(m.cur, m.info.UID, m.info.GID, id, m.props.OwnerImplied())
	m.vp.SetContent(m.effectiveText())
	m.vp.GotoTop()
	m.scr = scrEffective
}

func (m *Model) effectiveText() string {
	var b strings.Builder
	id, res := m.effID, m.effRes
	fmt.Fprintf(&b, "%s %s  %s\n", styleLabel.Render("Identity:"), styleValue.Render(id.Label), styleMuted.Render("("+id.Describe()+")"))
	own := fmt.Sprintf("owner %s (%d), group %s (%d)", m.info.Owner, m.info.UID, m.info.Group, m.info.GID)
	fmt.Fprintf(&b, "%s %s  %s\n", styleLabel.Render("Object:  "), fitLeft(m.path, m.width-len(own)-13), styleMuted.Render(own))
	if m.modified() {
		b.WriteString(styleWarn.Render("Evaluated against the edited ACL (pending changes included).") + "\n")
	}
	b.WriteString("\n")
	granted := res.Granted()
	fmt.Fprintf(&b, "%s %s  %s\n", styleLabel.Render("Effective access:"), styleValue.Render(acl.Summary(granted)), styleMuted.Render(granted.Short()))
	var sets []string
	for _, p := range acl.Presets {
		mark := "✗"
		if granted&p.Perms == p.Perms {
			mark = "✓"
		}
		sets = append(sets, mark+" "+p.Name)
	}
	fmt.Fprintf(&b, "%s %s\n\n", styleLabel.Render("Basic sets:      "), strings.Join(sets, "   "))

	lw := 20
	if m.width >= 110 {
		lw = 30
	}
	fmt.Fprintf(&b, "%s\n", styleHeader.Render(fit("   Permission", 22+lw)+fit("Result", 18)+"Decided by"))
	for i, r := range res {
		pi := acl.PermTable[i]
		mark, st := "–", styleMuted
		switch r.Verdict {
		case acl.Allowed, acl.Implied, acl.Privileged:
			mark, st = "✓", styleAllow
		case acl.Denied:
			mark, st = "✗", styleDeny
		}
		by := ""
		if r.Entry >= 0 && r.Entry < len(m.cur) {
			by = fmt.Sprintf("#%d %s", r.Entry, m.cur[r.Entry].String())
			if r.Verdict == acl.Privileged {
				by = "(uid 0; privilege overrides " + by + ")"
			}
		} else if r.Verdict == acl.NotGranted {
			by = "(no matching entry: implicit deny)"
		} else if r.Verdict == acl.Implied {
			by = "(owner; granted by the kernel regardless of the ACL)"
		} else if r.Verdict == acl.Privileged {
			by = "(uid 0; granted by privilege)"
		}
		line := fmt.Sprintf(" %s %c  %-16s %s", mark, pi.Short, pi.Long, fit(pi.Label, lw)) + " " + fit(r.Verdict.String(), 17) + " " + by
		b.WriteString(st.Render(fit(line, m.width-1)) + "\n")
	}
	b.WriteString("\n" + styleMuted.Render("Notes: entries are scanned top to bottom and the first one that matches the identity and mentions a bit decides;") + "\n")
	b.WriteString(styleMuted.Render("inherit-only entries are skipped. delete also depends on delete_child of the parent directory; execute on a") + "\n")
	b.WriteString(styleMuted.Render("regular file also needs an x bit in its mode. Owner-implied bits follow the file system (ZFS: read_acl, read_attributes,") + "\n")
	b.WriteString(styleMuted.Render("write_acl; UFS: + write_attributes). The superuser is granted everything the ACL does not allow via privileges.") + "\n")
	return b.String()
}

// pickPrincipal opens the principal picker for the editor.
func (m *Model) pickPrincipal() tea.Cmd {
	m.formVals.str = m.editor.entry.Principal()
	if !m.editor.entry.Tag.HasQualifier() {
		m.formVals.str = m.editor.entry.Tag.String()
	}
	items := append([]pickItem{
		{"owner@      — the file's owner", "owner@"},
		{"group@      — the file's owning group", "group@"},
		{"everyone@   — everyone (including owner and group)", "everyone@"},
		{"» type a principal manually (user:NAME, group:NAME, user:UID, group:GID)…", manualPrincipal},
	}, m.userItems(true)...)
	items = append(items, m.groupItems(true)...)
	return m.openPicker("Select a principal", "owner@/group@/everyone@ are the NFSv4 special principals.", items, m.formVals.str, func(m *Model, v string) tea.Cmd {
		if v == manualPrincipal {
			m.formVals.str = ""
			return m.openForm(manualPrincipalForm(&m.formVals.str), func(m *Model) tea.Cmd {
				m.applyPrincipalChoice()
				return nil
			}, (*Model).cancelPrincipalPick)
		}
		m.formVals.str = v
		m.applyPrincipalChoice()
		return nil
	}, (*Model).cancelPrincipalPick)
}

// cancelPrincipalPick is the esc handler of the principal pickers: for a new
// entry whose principal was never chosen it abandons the add altogether,
// otherwise it returns to the editor.
func (m *Model) cancelPrincipalPick() {
	if m.editIndex < 0 && m.editor != nil && m.editor.fresh {
		m.scr = scrMain
		m.setStatus("Add cancelled")
		return
	}
	m.scr = scrEditor
}

func (m *Model) applyPrincipalChoice() {
	m.scr = scrEditor
	if e, err := principalFromChoice(m.formVals.str); err == nil {
		m.editor.SetPrincipal(e)
		m.editor.fresh = false
	} else {
		m.editor.errMsg = err.Error()
	}
}

func (m *Model) updateEditor(msg tea.Msg) (tea.Model, tea.Cmd) {
	var act editorAction
	if mm, ok := msg.(tea.MouseMsg); ok {
		act = m.editor.Mouse(mm)
	} else {
		act = m.editor.Update(msg)
	}
	switch act {
	case actCancel:
		m.scr = scrMain
	case actPickPrincipal:
		return m, m.pickPrincipal()
	case actOK:
		m.push()
		e := m.editor.entry
		if m.editIndex >= 0 {
			m.cur[m.editIndex] = e
			m.cursor = m.editIndex
		} else {
			at := min(m.editInsertAt, len(m.cur))
			m.cur = append(m.cur[:at], append(acl.ACL{e}, m.cur[at:]...)...)
			m.cursor = at
		}
		m.setStatus("Entry updated — press A to apply")
		m.scr = scrMain
		m.clampCursor()
	}
	return m, nil
}

func (m *Model) updateForm(msg tea.Msg) (tea.Model, tea.Cmd) {
	fm, cmd := m.form.Update(msg)
	if f, ok := fm.(*huh.Form); ok {
		m.form.Form = f
	}
	switch m.form.State {
	case huh.StateCompleted:
		done := m.onForm
		m.form, m.onForm = nil, nil
		m.scr = m.prevScr
		if done != nil {
			return m, tea.Batch(cmd, done(m))
		}
	case huh.StateAborted:
		abort := m.onAbort
		m.form, m.onForm = nil, nil
		m.scr = m.prevScr
		if abort != nil {
			abort(m)
		} else if m.scr == scrForm {
			m.scr = scrMain
		}
	}
	return m, cmd
}

func (m *Model) startApply() tea.Cmd {
	if !m.modified() {
		m.setStatus("No pending changes")
		return nil
	}
	if err := m.cur.Validate(m.anyDir()); err != nil {
		m.setError(err.Error())
		return nil
	}
	if !m.anyDir() || !m.aclModified() {
		m.scope = acl.ScopeThisOnly
		return m.buildPlan()
	}
	m.formVals.scope = int(acl.ScopeThisOnly)
	return m.openForm(scopeForm(fitLeft(m.label(), min(m.width, 110)-40), &m.formVals.scope), func(m *Model) tea.Cmd {
		m.scope = acl.Scope(m.formVals.scope)
		return m.buildPlan()
	}, nil)
}

func (m *Model) buildPlan() tea.Cmd {
	targets, cur, scope, props := append([]*acl.FileInfo{}, m.targets...), m.cur.Clone(), m.scope, m.props
	uid, gid, rec, aclChanged := m.newUID, m.newGID, m.chownRecursive, m.aclModified()
	return m.busy("Computing changes…", func(pr *progress) tea.Msg {
		var p *acl.Plan
		if aclChanged {
			var err error
			if p, err = acl.BuildPlanMultiProgress(targets, cur, scope, props, pr.set); err != nil {
				return planBuiltMsg{nil, err}
			}
		} else {
			p = &acl.Plan{Props: props}
		}
		for _, t := range targets {
			p.AddChown(t, uid, gid, rec)
		}
		return planBuiltMsg{p, nil}
	})
}

func (m *Model) updatePlan(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "esc", "n", "q":
			m.scr = scrMain
			return m, nil
		case "enter", "y":
			plan := m.plan
			if plan.Empty() {
				m.scr = scrMain
				m.setStatus("Nothing to do")
				return m, nil
			}
			n := len(plan.Changed()) + len(plan.Chowns)
			return m, m.busy(fmt.Sprintf("Applying %d change(s)…", n), func(pr *progress) tea.Msg {
				errs := plan.Execute(func(done, total int) {
					pr.total.Store(int64(total))
					pr.n.Store(int64(done))
				})
				return appliedMsg{errs, n}
			})
		}
	}
	var cmd tea.Cmd
	m.vp, cmd = m.vp.Update(msg)
	return m, cmd
}

func (m *Model) planText() string {
	p := m.plan
	var b strings.Builder
	changed := p.Changed()
	fmt.Fprintf(&b, "%s\n", styleHeader.Render("Scope: "+m.scope.String()))
	if len(m.targets) > 1 {
		fmt.Fprintf(&b, "%s %d objects (regular files get the ACL without inheritance flags)\n", styleLabel.Render("Targets:"), len(m.targets))
	}
	if m.scope != acl.ScopeThisOnly {
		fmt.Fprintf(&b, "%s %s\n", styleLabel.Render("Inheritance:"), p.Props.String())
		fmt.Fprintf(&b, "%s\n", styleMuted.Render("  "+p.Props.Describe()))
	}
	fmt.Fprintf(&b, "%d path(s) examined, %d to change, %d unchanged", len(p.Steps), len(changed), len(p.Steps)-len(changed))
	if len(p.Skipped) > 0 {
		fmt.Fprintf(&b, ", %d symlink(s) skipped", len(p.Skipped))
	}
	b.WriteString("\n")
	for _, e := range p.Errors {
		b.WriteString(styleWarn.Render("warning: "+e.Error()) + "\n")
	}
	if probs := preflight(p, m.path); len(probs) > 0 {
		b.WriteString(styleErr.Render(fmt.Sprintf("⚠ %d change(s) will probably be refused for the current user:", len(probs))) + "\n")
		for i, pr := range probs {
			if i == 6 {
				b.WriteString(styleMuted.Render(fmt.Sprintf("  … and %d more", len(probs)-6)) + "\n")
				break
			}
			b.WriteString(styleWarn.Render("  "+pr.String()) + "\n")
		}
	}
	b.WriteString("\n")
	groups := p.Groups()
	for i, g := range groups {
		fmt.Fprintf(&b, "%s %s\n", styleFocus.Render(fmt.Sprintf("[%d/%d]", i+1, len(groups))), wrapCommand(g.Args, m.width-7, "      "))
		limit := 8
		for j, f := range g.Files {
			if j == limit {
				fmt.Fprintf(&b, "      %s\n", styleMuted.Render(fmt.Sprintf("… and %d more", len(g.Files)-limit)))
				break
			}
			fmt.Fprintf(&b, "      %s\n", f)
		}
		if i == 0 && len(changed) > 0 {
			// show the resulting ACL of the first (root) step for orientation
			b.WriteString(styleMuted.Render("      resulting ACL of "+changed[0].Path+":") + "\n")
			for _, line := range strings.Split(strings.TrimRight(changed[0].New.Lines(), "\n"), "\n") {
				b.WriteString("      " + styleMuted.Render(line) + "\n")
			}
			mode := acl.DerivedMode(changed[0].New, m.info.UID, m.info.GID, p.Props)
			b.WriteString(styleMuted.Render(fmt.Sprintf("      mode after apply (derived from the ACL by the kernel): %04o %s", mode, mode.Perm().String()[1:])) + "\n")
		}
		b.WriteString("\n")
	}
	if len(p.Chowns) > 0 {
		fmt.Fprintf(&b, "%s %d path(s)\n", styleHeader.Render("Ownership:"), len(p.Chowns))
		limit := 8
		for j, c := range p.Chowns {
			if j == limit {
				fmt.Fprintf(&b, "      %s\n", styleMuted.Render(fmt.Sprintf("… and %d more", len(p.Chowns)-limit)))
				break
			}
			fmt.Fprintf(&b, "      %s\n", c.String())
		}
		b.WriteString(styleMuted.Render("      (applied after the ACL changes; changing the owner to another user requires root)") + "\n\n")
	}
	if p.Empty() {
		b.WriteString(styleMuted.Render("Nothing to do.") + "\n")
	}
	return b.String()
}

// ---------------------------------------------------------------- views

func (m *Model) View() string {
	if m.quitting {
		if m.errMsg != "" {
			return styleErr.Render("facl: "+m.errMsg) + "\n"
		}
		return ""
	}
	switch m.scr {
	case scrEditor:
		return m.editor.View()
	case scrForm:
		return m.formView()
	case scrPicker:
		return m.pk.View()
	case scrPlan:
		return m.frame("Apply changes — preview", m.vp.View(),
			helpLine("enter/y", "apply", "esc/n", "back", "↑↓", "scroll"))
	case scrResult:
		return m.frame("Apply changes — result", m.vp.View(), helpLine("enter/esc", "back (reloads the ACL)"))
	case scrHelp:
		return m.frame("Help", m.vp.View(), helpLine("esc/q", "back", "↑↓", "scroll"))
	case scrKeys:
		return m.frame("Keys", m.vp.View(), helpLine("esc/h", "back", "?", "full help"))
	case scrEffective:
		return m.frame("Effective access", m.vp.View(), helpLine("E/enter", "another user or group", "esc", "back", "↑↓", "scroll"))
	case scrFiles:
		return m.frame("Selected objects", m.vp.View(), helpLine("esc/f", "back", "↑↓", "scroll"))
	case scrChmod:
		return m.frame("chmod preview", m.vp.View(), helpLine("enter", "take as edit", "c", "another mode", "esc", "back"))
	case scrAudit:
		return m.frame("Inheritance drift audit", m.vp.View(), helpLine("enter", "fix (propagate)", "esc", "back", "↑↓", "scroll"))
	case scrBusy:
		body := "\n  " + m.busyMsg + "\n"
		if m.prog != nil {
			if ps := m.prog.String(); ps != "" {
				body += "  " + styleMuted.Render(fit(ps, m.width-4)) + "\n"
			}
		}
		return m.frame("Working", body, "")
	}
	return m.mainView()
}

func (m *Model) formView() string {
	title := styleTitle.Width(m.width).Render("facl — " + fitLeft(m.label(), m.width-9))
	return title + "\n\n" + m.form.View()
}

func (m *Model) frame(title, body, help string) string {
	t := styleTitle.Width(m.width).Render("facl — " + title + " — " + fitLeft(m.label(), m.width-len([]rune(title))-12))
	return t + "\n" + body + "\n" + help
}

func (m *Model) mainView() string {
	if m.info == nil {
		return styleTitle.Width(m.width).Render("facl") + "\n\n  Loading " + m.label() + "…\n"
	}
	var b strings.Builder
	const titlePrefix = "Advanced Security Settings for "
	b.WriteString(styleTitle.Width(m.width).Render(titlePrefix+fitLeft(m.label(), m.width-len(titlePrefix)-2)) + "\n")
	kind := "file"
	if m.info.IsDir {
		kind = "directory"
	}
	modeStr := m.info.Mode.String()
	info := fmt.Sprintf("   (%s, %s %04o)", kind, modeStr, m.info.Mode.Perm())
	b.WriteString(styleLabel.Render(" Name:  ") + styleValue.Render(fitLeft(m.path, m.width-8-len(info))) +
		styleMuted.Render(info) + "\n")
	ownerStr, groupStr := m.ownerLabel()
	b.WriteString(styleLabel.Render(" Owner: ") + ownerStr +
		styleLabel.Render("   Group: ") + groupStr +
		styleMuted.Render("   "+m.props.String()) + "\n")
	var extra []string
	if len(m.targets) > 1 {
		dirs := 0
		for _, t := range m.targets {
			if t.IsDir {
				dirs++
			}
		}
		sel := fmt.Sprintf("Selection: %d objects (%d directories, %d files) — ACL shown is the first one's", len(m.targets), dirs, len(m.targets)-dirs)
		if d := m.differing(); d > 0 {
			sel += styleWarn.Render(fmt.Sprintf("; %d differ", d))
		}
		extra = append(extra, styleMuted.Render(sel+" (f to list)"))
	}
	if m.props.NFS {
		// the NFS warning is the important one (it covers aclmode too)
		used := 0
		for _, e := range extra {
			used += lipgloss.Width(e) + 3
		}
		extra = append(extra, nfsWarning(m.props, m.width-2-used))
	} else if w := chmodWarning(m.props, len(m.targets) > 1); w != "" {
		extra = append(extra, w)
	}
	b.WriteString(" " + strings.Join(extra, "   ") + "\n")

	hdr := " Permission entries"
	if m.modified() {
		hdr += styleWarn.Render("  ● modified — press A to apply")
	}
	b.WriteString(hdr + "\n")

	// columns
	showPerms := m.width >= 96
	wIdx, wType, wAccess, wPerms, wInh := 3, 5, 14, 14, 3
	fixed := wIdx + wType + wAccess + wInh + 6 // separators
	if showPerms {
		fixed += wPerms + 1
	}
	wPrincipal := 22
	wApplies := m.width - fixed - wPrincipal - 1
	if wApplies < 14 {
		wPrincipal = max(10, wPrincipal+wApplies-14)
		wApplies = m.width - fixed - wPrincipal - 1
	}
	applyHdr := "Applies to"
	if !m.anyDir() {
		applyHdr = "Flags"
	}
	header := " " + fit("#", wIdx) + " " + fit("Type", wType) + " " + fit("Principal", wPrincipal) + " " + fit("Access", wAccess) + " "
	if showPerms {
		header += fit("Perms", wPerms) + " "
	}
	header += fit("Inh", wInh) + " " + fit(applyHdr, wApplies)
	b.WriteString(styleHeader.Render(header) + "\n")

	h := m.listHeight()
	m.tableTop = strings.Count(b.String(), "\n")
	for i := m.offset; i < len(m.cur) && i < m.offset+h; i++ {
		e := m.cur[i]
		typ := "Allow"
		if e.Deny {
			typ = "Deny"
		}
		inh := "No"
		if e.Flags&acl.Inherited != 0 {
			inh = "Yes"
		}
		applies := e.AppliesTo().String()
		if e.Flags&acl.NoPropagate != 0 {
			applies += " (no propagate)"
		}
		if !m.anyDir() {
			applies = e.Flags.Short()
		} else if e.Flags&acl.InheritOnly != 0 && e.Flags&(acl.FileInherit|acl.DirInherit) == 0 {
			applies = "invalid: " + e.Flags.Short()
		}
		row := " " + fit(fmt.Sprint(i), wIdx) + " " + fit(typ, wType) + " " + fit(e.Principal(), wPrincipal) + " " + fit(acl.Summary(e.Perms), wAccess) + " "
		if showPerms {
			row += fit(e.Perms.Short(), wPerms) + " "
		}
		row += fit(inh, wInh) + " " + fit(applies, wApplies)
		switch {
		case i == m.cursor:
			row = styleSelected.Render(row)
		case e.Deny:
			row = styleDeny.Render(row)
		case e.Flags&acl.Inherited != 0:
			row = styleMuted.Render(row)
		default:
			row = styleAllow.Render(row)
		}
		b.WriteString(row + "\n")
	}
	for i := len(m.cur) - m.offset; i < h; i++ {
		b.WriteString("\n")
	}
	if len(m.cur) > h {
		b.WriteString(styleMuted.Render(fmt.Sprintf(" (%d–%d of %d)", m.offset+1, min(m.offset+h, len(m.cur)), len(m.cur))))
	}
	b.WriteString("\n")

	// detail of selected entry
	if m.cursor < len(m.cur) {
		e := m.cur[m.cursor]
		b.WriteString(styleLabel.Render(" Entry: ") + e.String() + "\n")
		long := e.Perms.Long()
		if long == "" {
			long = "(no permissions)"
		}
		b.WriteString(styleMuted.Render(" "+fit(long, m.width-2)) + "\n")
	} else {
		b.WriteString("\n\n")
	}

	switch {
	case m.errMsg != "":
		b.WriteString(styleErr.Render(" "+fit(m.errMsg, m.width-2)) + "\n")
	case m.status != "":
		b.WriteString(styleOK.Render(" "+fit(m.status, m.width-2)) + "\n")
	default:
		b.WriteString("\n")
	}
	if m.width < 96 {
		// narrow console: keep it to what fits and point at the key map
		b.WriteString(" " + helpLine("↑↓", "select", "enter", "edit", "a", "add", "d", "remove", "u", "undo") + "\n")
		b.WriteString(" " + helpLine("A", "apply", "o", "owner", "y/p", "yank/paste", "E", "effective", "c", "chmod") + "\n")
		b.WriteString(" " + helpLine("h", "all keys", "?", "help", "q/esc", "quit"))
	} else {
		b.WriteString(" " + helpLine("↑↓", "select", "enter", "edit", "a", "add", "d", "remove", "K/J", "reorder", "u", "undo", "b", "trivial", "i", "inheritance") + "\n")
		b.WriteString(" " + helpLine("A", "apply", "o", "owner", "y/p", "yank/paste", "Y/P", "templates", "E", "effective access", "c", "chmod preview") + "\n")
		third := []string{"D", "drift audit", "m", "mouse"}
		if len(m.targets) > 1 {
			third = append(third, "f", "selection")
		}
		third = append(third, "h", "all keys", "r", "reload", "?", "help", "q/esc", "quit")
		b.WriteString(" " + helpLine(third...))
	}
	return lipgloss.NewStyle().MaxWidth(m.width).Render(b.String())
}

// Run starts the TUI on one or more paths; mouse enables mouse reporting
// from the start (it can also be toggled with m).
func Run(paths []string, mouse bool, fs *acl.FSProps) error {
	m := New(paths...)
	m.fs = fs
	opts := []tea.ProgramOption{tea.WithAltScreen()}
	if mouse {
		m.mouse = true
		opts = append(opts, tea.WithMouseCellMotion())
	}
	p := tea.NewProgram(m, opts...)
	final, err := p.Run()
	if err != nil {
		return err
	}
	if m, ok := final.(*Model); ok && m.info == nil && m.errMsg != "" {
		fmt.Fprintln(os.Stderr, "facl:", m.errMsg)
		os.Exit(1)
	}
	return nil
}

// wrapCommand renders "setfacl args... -" on one line if it fits in width,
// otherwise as a multi-line shell command using backslash continuations
// (one ACL entry per line), which can still be pasted into a shell.
func wrapCommand(args []string, width int, indent string) string {
	one := acl.CommandLine(args, "-")
	if len([]rune(one)) <= width {
		return one
	}
	var b strings.Builder
	b.WriteString("setfacl \\\n")
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "-a" || a == "-x") && i+1 < len(args) {
			b.WriteString(indent + "  " + a + " " + acl.ShellQuote(args[i+1]))
			i++
			if a == "-a" && i+1 < len(args) {
				i++
				entries := strings.Split(args[i], ",")
				for j, e := range entries {
					if j > 0 {
						b.WriteString(indent + "       ")
					} else {
						b.WriteString(" ")
					}
					b.WriteString(acl.ShellQuote(e))
					if j < len(entries)-1 {
						b.WriteString(",\\\n")
					} else {
						b.WriteString(" \\\n")
					}
				}
				continue
			}
			b.WriteString(" \\\n")
			continue
		}
		b.WriteString(indent + "  " + acl.ShellQuote(a) + " \\\n")
	}
	b.WriteString(indent + "  -")
	return b.String()
}

// chmodWarning flags file systems where a plain chmod throws the ACL away.
func chmodWarning(p acl.FSProps, short bool) string {
	if !p.ZFS || p.Mode == acl.ACLModeDiscard {
		if short {
			return styleWarn.Render("⚠ chmod discards ACLs (c)")
		}
		return styleWarn.Render("⚠ chmod discards non-trivial ACLs on this file system (c to preview)")
	}
	return ""
}

// nfsWarning is the header warning for NFS client mounts: the longest
// wording that fits in avail cells (the shortest one regardless).
func nfsWarning(p acl.FSProps, avail int) string {
	if !p.NFS {
		return ""
	}
	assumed, fs := "", ""
	if p.Assumed {
		assumed, fs = " (semantics assumed — start with -fs to set them)", ", assumed (-fs)"
	}
	for _, s := range []string{
		"⚠ NFS client mount: the server does the inheritance and chmod" + assumed + "; no inherited flag, no audit (? for details)",
		"⚠ NFS: server-side inheritance" + fs + "; no inherited flag, no audit (?)",
		"⚠ NFS: server inheritance" + fs + "; no I flag/audit (?)",
	} {
		if lipgloss.Width(s) <= avail {
			return styleWarn.Render(s)
		}
	}
	return styleWarn.Render("⚠ NFS (?)")
}

// preflight runs Plan.Preflight for the current user (best effort).
func preflight(p *acl.Plan, path string) []acl.Problem {
	me, err := user.Current()
	if err != nil {
		return nil
	}
	id, err := acl.IdentityFor("user:" + me.Username)
	if err != nil {
		return nil
	}
	return p.Preflight(id, p.Props.OwnerImplied())
}
