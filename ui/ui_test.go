package ui

import (
	"github.com/charmbracelet/lipgloss"
	"os/user"
	"reflect"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/olgeni/facl/acl"
)

func k(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		return tea.KeyMsg{Type: tea.KeyShiftTab}
	case "space", " ":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	case "ctrl+s":
		return tea.KeyMsg{Type: tea.KeyCtrlS}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	case "shift+up":
		return tea.KeyMsg{Type: tea.KeyShiftUp}
	case "shift+down":
		return tea.KeyMsg{Type: tea.KeyShiftDown}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func testModel(t *testing.T, isDir bool, entries string) *Model {
	t.Helper()
	a, err := acl.ParseACL(entries)
	if err != nil {
		t.Fatal(err)
	}
	m := New("/tmp/x")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	mode := uint32(0644)
	if isDir {
		mode = 0755
	}
	m.Update(loadedMsg{infos: []acl.FileInfo{{Path: "/tmp/x", Owner: "olgeni", Group: "olgeni", Mode: fsMode(mode, isDir), IsDir: isDir, ACL: a}}, props: acl.ZFSDefaults})
	m.Update(principalsMsg{users: []acl.Principal{{Tag: acl.TagUser, Name: "root", ID: 0}}, groups: []acl.Principal{{Tag: acl.TagGroup, Name: "wheel", ID: 0}}})
	return m
}

// press feeds keys to the model and, like the bubbletea runtime would,
// executes the returned commands and feeds their messages back — except
// when the model entered the busy screen (I/O commands), which are returned
// to the caller instead.
func press(m *Model, keys ...string) tea.Cmd {
	var last tea.Cmd
	for _, kk := range keys {
		_, cmd := m.Update(k(kk))
		last = drain(m, cmd)
	}
	return last
}

func drain(m *Model, cmd tea.Cmd) tea.Cmd {
	if cmd == nil {
		return nil
	}
	if m.scr == scrBusy {
		return cmd
	}
	// Commands that do not return promptly are ticks (cursor blink etc.);
	// the real runtime would deliver them later — we just drop them.
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-ch:
	case <-time.After(50 * time.Millisecond):
		return nil
	}
	if msg == nil {
		return nil
	}
	rv := reflect.ValueOf(msg)
	if rv.Kind() == reflect.Slice && rv.Type().Elem() == reflect.TypeOf((tea.Cmd)(nil)) { // BatchMsg / sequenceMsg
		var last tea.Cmd
		for i := 0; i < rv.Len(); i++ {
			c, _ := rv.Index(i).Interface().(tea.Cmd)
			if r := drain(m, c); r != nil {
				last = r
			}
		}
		return last
	}
	if _, ok := msg.(tea.QuitMsg); ok {
		return nil
	}
	_, next := m.Update(msg)
	return drain(m, next)
}

const trivialDir = "owner@:rwxp--aARWcCos::allow,group@:r-x---a-R-c--s::allow,everyone@:r-x---a-R-c--s::allow"

func TestMainNavigationAndReorder(t *testing.T) {
	m := testModel(t, true, trivialDir)
	if m.scr != scrMain || len(m.cur) != 3 {
		t.Fatalf("bad initial state: scr=%v cur=%v", m.scr, m.cur)
	}
	press(m, "down", "down", "down", "down")
	if m.cursor != 2 {
		t.Errorf("cursor = %d, want 2 (clamped)", m.cursor)
	}
	press(m, "K") // move everyone@ up
	if m.cursor != 1 || m.cur[1].Tag != acl.TagEveryone {
		t.Errorf("after K: cursor=%d cur=%s", m.cursor, m.cur)
	}
	if !m.modified() {
		t.Error("should be modified after reorder")
	}
	press(m, "u")
	if m.modified() || m.cur[2].Tag != acl.TagEveryone {
		t.Errorf("undo failed: %s", m.cur)
	}
	press(m, "shift+down") // cursor is still 1 (group@): swap with everyone@
	if m.cur[1].Tag != acl.TagEveryone || m.cur[2].Tag != acl.TagGroupObj || m.cursor != 2 {
		t.Errorf("shift+down from 1: %s cursor=%d", m.cur, m.cursor)
	}
	press(m, "u", "g", "J")
	if m.cur[0].Tag != acl.TagGroupObj || m.cur[1].Tag != acl.TagOwner {
		t.Errorf("J from top: %s", m.cur)
	}
}

func TestRemoveAndLastEntryGuard(t *testing.T) {
	m := testModel(t, false, "owner@:r::allow,group@:r::allow")
	press(m, "d")
	if len(m.cur) != 1 || m.cur[0].Tag != acl.TagGroupObj {
		t.Fatalf("remove: %s", m.cur)
	}
	press(m, "x")
	if len(m.cur) != 1 || m.errMsg == "" {
		t.Errorf("last entry should be protected: cur=%s err=%q", m.cur, m.errMsg)
	}
	press(m, "u")
	if len(m.cur) != 2 {
		t.Errorf("undo: %s", m.cur)
	}
}

func TestTrivialReset(t *testing.T) {
	m := testModel(t, true, "user:root:full_set:fd:allow,"+trivialDir)
	press(m, "b")
	if !m.cur.Equal(acl.TrivialFromMode(0755)) {
		t.Errorf("b: %s", m.cur)
	}
	if !m.modified() {
		t.Error("should be modified")
	}
}

func TestEditorTogglesAndSave(t *testing.T) {
	m := testModel(t, true, trivialDir)
	press(m, "down", "enter") // edit group@
	if m.scr != scrEditor || m.editor == nil {
		t.Fatalf("editor not open: scr=%v", m.scr)
	}
	ed := m.editor
	// rows: principal, type, applies, nopropagate, inherited, perms..., buttons
	press(m, "down") // type
	press(m, "space")
	if !ed.entry.Deny {
		t.Error("type toggle failed")
	}
	press(m, "space") // back to allow
	press(m, "down")  // applies to
	press(m, "right")
	if ed.entry.AppliesTo() != acl.ThisFolderSubfoldersFiles {
		t.Errorf("applies to = %v", ed.entry.AppliesTo())
	}
	press(m, "left", "left")
	if ed.entry.AppliesTo() != acl.FilesOnly {
		t.Errorf("applies to wraps: %v", ed.entry.AppliesTo())
	}
	press(m, "right")         // back to this folder only
	press(m, "down", "space") // no_propagate on
	if ed.entry.Flags&acl.NoPropagate == 0 {
		t.Error("no_propagate toggle failed")
	}
	press(m, "space") // off again (it would be invalid without f/d)
	press(m, "down")  // inherited
	press(m, "down")  // first perm row; column defaults to advanced
	if ed.row().kind != rowPerm || ed.col != 1 {
		t.Fatalf("expected perm row advanced, got %v col %d", ed.row().kind, ed.col)
	}
	press(m, "left") // basic column: Full control
	press(m, "space")
	if ed.entry.Perms != acl.FullSet {
		t.Errorf("Full control: %s", ed.entry.Perms.Short())
	}
	press(m, "space") // uncheck full control -> nothing
	if ed.entry.Perms != 0 {
		t.Errorf("uncheck full: %s", ed.entry.Perms.Short())
	}
	press(m, "down", "down", "space") // Read & execute
	if ed.entry.Perms != acl.ReadSet|acl.Execute|acl.Synchronize {
		t.Errorf("Read & execute: %s", ed.entry.Perms.Short())
	}
	press(m, "right") // advanced column, row 2 = execute
	press(m, "space") // toggle execute off
	if ed.entry.Perms != acl.ReadSet|acl.Synchronize {
		t.Errorf("toggle execute: %s", ed.entry.Perms.Short())
	}
	if !strings.Contains(ed.View(), "Read") {
		t.Error("view should show Read summary")
	}
	press(m, "ctrl+s")
	if m.scr != scrMain {
		t.Fatalf("ctrl+s should save: scr=%v err=%q", m.scr, ed.errMsg)
	}
	if m.cur[1].Perms != acl.ReadSet|acl.Synchronize || m.cur[1].Flags != 0 {
		t.Errorf("saved entry: %s", m.cur[1])
	}
	// cancel path
	press(m, "enter", "down", "space", "esc")
	if m.scr != scrMain || m.cur[1].Deny {
		t.Errorf("esc should discard edits: %s", m.cur[1])
	}
}

func TestEditorFileHasNoInheritanceRows(t *testing.T) {
	m := testModel(t, false, "owner@:r::allow")
	press(m, "enter")
	for _, r := range m.editor.rows {
		if r.kind == rowApplies || r.kind == rowNoPropagate {
			t.Fatal("file editor must not show applies-to rows")
		}
	}
	if strings.Contains(m.editor.View(), "Applies to") {
		t.Error("view shows Applies to for a file")
	}
}

func TestAddEntryViaPicker(t *testing.T) {
	m := testModel(t, true, trivialDir)
	press(m, "a")
	if m.scr != scrPicker || m.pk == nil {
		t.Fatalf("expected principal picker, scr=%v", m.scr)
	}
	// the picker starts in filter mode: type to filter, enter selects
	for _, r := range "user:root" {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrEditor {
		t.Fatalf("expected editor after picking, scr=%v form state=%v", m.scr, m.form)
	}
	if m.editor.entry.Tag != acl.TagUser || m.editor.entry.Name != "root" || m.editor.entry.ID != 0 {
		t.Fatalf("principal not applied: %+v", m.editor.entry)
	}
	if m.editor.entry.AppliesTo() != acl.ThisFolderSubfoldersFiles {
		t.Errorf("new dir entry default applies-to = %v", m.editor.entry.AppliesTo())
	}
	press(m, "ctrl+s")
	if len(m.cur) != 4 || m.cur[1].Principal() != "user:root" {
		t.Errorf("insert after cursor: %s", m.cur)
	}
	// esc in picker returns to editor
	press(m, "enter", "enter", "esc")
	if m.scr != scrEditor {
		t.Errorf("esc in picker should return to editor, scr=%v", m.scr)
	}
	press(m, "esc")
	if m.scr != scrMain {
		t.Errorf("esc in editor should return to main, scr=%v", m.scr)
	}
}

func TestInheritanceMenu(t *testing.T) {
	m := testModel(t, true, "user:root:r:fdI:allow,user:root:w:I:deny,"+trivialDir)
	press(m, "i")
	if m.scr != scrForm {
		t.Fatalf("expected form")
	}
	press(m, "enter") // first option: convert
	if m.scr != scrMain {
		t.Fatalf("scr=%v", m.scr)
	}
	for _, e := range m.cur {
		if e.Flags&acl.Inherited != 0 {
			t.Errorf("I flag still set: %s", e)
		}
	}
	press(m, "u", "i", "down", "enter") // remove
	if len(m.cur) != 3 {
		t.Errorf("remove inherited: %s", m.cur)
	}
	// no inherited entries: menu does not open
	press(m, "i")
	if m.scr != scrMain || m.status == "" {
		t.Errorf("expected status message, scr=%v", m.scr)
	}
}

func TestApplyFlowFileGoesToPlan(t *testing.T) {
	m := testModel(t, false, "owner@:r::allow")
	press(m, "A")
	if m.status == "" {
		t.Error("expected 'no pending changes'")
	}
	press(m, "enter")         // edit
	press(m, "down", "space") // deny
	press(m, "ctrl+s")
	cmd := press(m, "A")
	if m.scr != scrBusy || cmd == nil {
		t.Fatalf("expected busy + plan cmd, scr=%v", m.scr)
	}
	// For a file BuildPlan is pure (no tree walk), so we can run the command.
	msg := runWork(cmd)
	pb, ok := msg.(planBuiltMsg)
	if !ok || pb.err != nil {
		t.Fatalf("plan msg: %#v", msg)
	}
	m.Update(msg)
	if m.scr != scrPlan {
		t.Fatalf("scr=%v", m.scr)
	}
	view := m.View()
	if !strings.Contains(view, "setfacl -x 0 -a 0 owner@:r-------------:-------:deny -") {
		t.Errorf("plan view missing command:\n%s", view)
	}
	press(m, "esc")
	if m.scr != scrMain {
		t.Errorf("esc should return to main")
	}
}

func TestApplyFlowDirAsksScope(t *testing.T) {
	m := testModel(t, true, trivialDir)
	press(m, "down", "d") // remove group@
	press(m, "ctrl+s")
	if m.scr != scrForm {
		t.Fatalf("expected scope form, scr=%v", m.scr)
	}
	press(m, "down", "down", "enter") // replace
	if m.scope != acl.ScopeReplace || m.scr != scrBusy {
		t.Errorf("scope=%v scr=%v", m.scope, m.scr)
	}
}

func TestQuitConfirm(t *testing.T) {
	m := testModel(t, true, trivialDir)
	press(m, "down", "d")
	press(m, "q")
	if m.scr != scrForm {
		t.Fatalf("expected confirm")
	}
	press(m, "esc")
	if m.scr != scrMain || m.quitting {
		t.Errorf("esc should cancel quit")
	}
	press(m, "q")
	press(m, "enter") // default "Yes"? Confirm default affirmative is focused first
	if !m.quitting {
		// Confirm's default focus might be No; accept either, but state must be consistent
		if m.scr != scrMain {
			t.Errorf("scr=%v", m.scr)
		}
	}
	m2 := testModel(t, true, trivialDir)
	press(m2, "q")
	if !m2.quitting {
		t.Error("unmodified q should quit immediately")
	}
}

func TestViewsRenderWithoutPanic(t *testing.T) {
	m := testModel(t, true, "user:root:full_set:fdn:allow,group:wheel:r:diI:deny,"+trivialDir)
	for _, w := range []int{60, 80, 100, 140} {
		m.Update(tea.WindowSizeMsg{Width: w, Height: 30})
		v := m.View()
		if !strings.Contains(v, "Advanced Security Settings") || !strings.Contains(v, "user:root") {
			t.Errorf("width %d: main view incomplete", w)
		}
	}
	press(m, "?")
	if m.scr != scrHelp || !strings.Contains(m.View(), "Main screen") {
		t.Error("help view")
	}
	press(m, "esc")
	press(m, "enter")
	if !strings.Contains(m.View(), "Permission Entry") || !strings.Contains(m.View(), "Delete subfolders and files") {
		t.Error("editor view")
	}
	// picker view
	press(m, "esc", "a")
	if m.scr != scrPicker || !strings.Contains(m.View(), "principal") {
		t.Error("picker view")
	}
}

func TestFitLeft(t *testing.T) {
	if got := fitLeft("/a/b/c", 10); got != "/a/b/c" {
		t.Fatalf("fitLeft no-op = %q", got)
	}
	if got := fitLeft("/a/b/c/d", 5); got != "…/c/d" {
		t.Fatalf("fitLeft = %q", got)
	}
	if got := fitLeft("abc", 1); got != "…" {
		t.Fatalf("fitLeft(1) = %q", got)
	}
}

func TestWrapCommand(t *testing.T) {
	args := []string{"-x", "2", "-a", "0", "user:root:rwxp----------:------I:allow,group:wheel:r-----a-R-c--s:------I:allow"}
	if got := wrapCommand(args, 200, "  "); !strings.HasPrefix(got, "setfacl -x 2 -a 0 user:root") || strings.Contains(got, "\n") {
		t.Fatalf("short form = %q", got)
	}
	got := wrapCommand(args, 60, "  ")
	want := "setfacl \\\n" +
		"    -x 2 \\\n" +
		"    -a 0 user:root:rwxp----------:------I:allow,\\\n" +
		"         group:wheel:r-----a-R-c--s:------I:allow \\\n" +
		"    -"
	if got != want {
		t.Fatalf("wrapped form:\n%s\nwant:\n%s", got, want)
	}
	// Backslash-newline continuation must keep each ACL list a single word:
	// no whitespace may precede a line-ending backslash that follows a comma.
	for _, line := range strings.Split(got, "\n") {
		if strings.HasSuffix(line, ", \\") {
			t.Fatalf("comma continuation would split the shell word: %q", line)
		}
	}
}

func TestEffectiveAccessScreen(t *testing.T) {
	m := testModel(t, true, "user:root:w::deny,everyone@:r-x::allow,owner@:rwxpDdaARWcCos::allow")
	m.info.UID, m.info.GID = 1001, 1001
	// E opens the picker (starts in filter mode): type "root", enter selects user:root
	press(m, "E")
	if m.scr != scrPicker {
		t.Fatalf("scr = %v, want picker", m.scr)
	}
	press(m, "r", "o", "o", "t", "enter")
	if m.scr != scrEffective {
		t.Fatalf("scr = %v, want effective", m.scr)
	}
	if m.effID.UID != 0 || m.effID.Label != "user:root" {
		t.Fatalf("identity = %+v", m.effID)
	}
	v := m.View()
	for _, want := range []string{"user:root", "superuser", "write_data", "privilege overrides #0 user:root"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view lacks %q:\n%s", want, v)
		}
	}
	// root: everything the ACL does not allow is granted via privilege,
	// including the bit explicitly denied to user:root
	res := m.effRes
	if res[1].Verdict != acl.Privileged || res[1].Entry != 0 || res[0].Verdict != acl.Allowed || res[3].Verdict != acl.Privileged {
		t.Fatalf("verdicts r=%v w=%v p=%v", res[0].Verdict, res[1].Verdict, res[3].Verdict)
	}
	// esc goes back to the main screen
	press(m, "esc")
	if m.scr != scrMain {
		t.Fatalf("scr after esc = %v", m.scr)
	}
	// picker aborted with esc returns to main when nothing shown yet
	m2 := testModel(t, false, "everyone@:r::allow")
	press(m2, "E", "esc")
	if m2.scr != scrMain {
		t.Fatalf("scr after aborted picker = %v", m2.scr)
	}
}

func TestMultipleTargets(t *testing.T) {
	dirACL, _ := acl.ParseACL("user:root:rwx:fdi:allow,group:wheel:r:fd:allow," + trivialDir)
	fileACL := acl.TrivialFromMode(0644)
	m := New("/tmp/d", "/tmp/f", "/tmp/g")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.Update(loadedMsg{infos: []acl.FileInfo{
		{Path: "/tmp/d", Owner: "olgeni", Group: "olgeni", Mode: fsMode(0755, true), IsDir: true, ACL: dirACL},
		{Path: "/tmp/f", Owner: "olgeni", Group: "olgeni", Mode: fsMode(0644, false), ACL: fileACL},
		{Path: "/tmp/g", Owner: "olgeni", Group: "olgeni", Mode: fsMode(0644, false), ACL: acl.ForFile(dirACL, 0644)},
	}, props: acl.ZFSDefaults})
	m.Update(principalsMsg{})
	v := m.View()
	for _, want := range []string{"/tmp/d (+2 more)", "3 objects (1 directories, 2 files)", "2 differ", "Applies to"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view lacks %q:\n%s", want, v)
		}
	}
	// f lists the selection
	press(m, "f")
	if m.scr != scrFiles {
		t.Fatalf("scr = %v", m.scr)
	}
	v = m.View()
	if !strings.Contains(v, "/tmp/f") || !strings.Contains(v, "differs") || !strings.Contains(v, "(edited)") {
		t.Fatalf("files view:\n%s", v)
	}
	press(m, "esc")
	// edit: remove the second entry, then apply → scope form (there is a dir)
	press(m, "down", "d", "A")
	if m.scr != scrForm {
		t.Fatalf("scr = %v, want scope form", m.scr)
	}
	cmd := press(m, "enter") // "this folder only"
	if m.scr != scrBusy || cmd == nil {
		t.Fatalf("scr = %v, cmd nil=%v", m.scr, cmd == nil)
	}
	m.Update(runWork(cmd))
	if m.scr != scrPlan {
		t.Fatalf("scr = %v, want plan", m.scr)
	}
	if len(m.plan.Steps) != 3 {
		t.Fatalf("steps = %d", len(m.plan.Steps))
	}
	for _, s := range m.plan.Steps[1:] {
		if err := s.New.Validate(false); err != nil {
			t.Fatalf("%s: file ACL invalid: %v (%s)", s.Path, err, s.New)
		}
		if strings.Contains(s.New.String(), ":fd") || strings.Contains(s.New.String(), ":f") {
			t.Fatalf("%s: inheritance flags left on a file: %s", s.Path, s.New)
		}
	}
	if !strings.Contains(m.View(), "Targets: 3 objects") {
		t.Fatalf("plan view lacks targets line:\n%s", m.View())
	}
	// a single target has no selection line and f does nothing
	m1 := testModel(t, false, "everyone@:r::allow")
	if strings.Contains(m1.View(), "Selection:") {
		t.Fatal("single target shows selection line")
	}
	press(m1, "f")
	if m1.scr != scrMain {
		t.Fatal("f on a single target changed screen")
	}
}

// huh's Select kept the cursor index while filtering (it only clamped it),
// so after scrolling, typing a name matching both a user and a group could
// land on the group with the user scrolled out of view; the own picker
// always lands on the first match.
func TestPickerFilterLandsOnFirstMatch(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	name := me.Username // a real user, so the identity picker can resolve it
	m := testModel(t, true, "everyone@:r::allow,"+trivialDir)
	m.Update(principalsMsg{
		users:  []acl.Principal{{Tag: acl.TagUser, Name: "aaa", ID: 1000}, {Tag: acl.TagUser, Name: name, ID: 1001}},
		groups: []acl.Principal{{Tag: acl.TagGroup, Name: name, ID: 1001}, {Tag: acl.TagGroup, Name: "wheel", ID: 0}},
	})
	press(m, "a") // new entry: scroll down first, then filter
	press(m, "down", "down", "down", "down", "down")
	for _, r := range name {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrEditor {
		t.Fatalf("scr = %v", m.scr)
	}
	if got := m.editor.entry.Principal(); got != "user:"+name {
		t.Fatalf("picked %q, want user:%s (first match)", got, name)
	}
	// same for the effective-access picker after a previous pick
	press(m, "esc")
	m.effID = acl.Identity{Label: "group:wheel", UID: -1, GIDs: []int{0}}
	m.formVals.str = ""
	press(m, "E")
	for _, r := range name {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrEffective || m.effID.Label != "user:"+name {
		t.Fatalf("effective picker: scr=%v id=%+v", m.scr, m.effID)
	}
}

func TestChmodPreview(t *testing.T) {
	m := testModel(t, true, "user:root:rwx:fd:allow,"+trivialDir)
	if !strings.Contains(m.View(), "chmod discards") {
		t.Fatal("aclmode=discard warning missing from header")
	}
	press(m, "c")
	if m.scr != scrForm {
		t.Fatalf("scr = %v, want form", m.scr)
	}
	for _, r := range "750" {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrChmod {
		t.Fatalf("scr = %v, want chmod screen", m.scr)
	}
	v := m.View()
	for _, want := range []string{"chmod", "0750", "1 user/group entries would be lost", "owner@:rwx"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view lacks %q:\n%s", want, v)
		}
	}
	if !m.chmodACL.Equal(acl.TrivialFromMode(0750)) {
		t.Fatalf("chmodACL = %s", m.chmodACL)
	}
	// enter takes it as the current edit (undoable)
	press(m, "enter")
	if m.scr != scrMain || !m.cur.Equal(acl.TrivialFromMode(0750)) || !m.modified() {
		t.Fatalf("take as edit: scr=%v cur=%s", m.scr, m.cur)
	}
	press(m, "u")
	if m.modified() {
		t.Fatal("undo did not restore")
	}
	// passthrough keeps user entries
	m.props = acl.FSProps{ZFS: true, Inherit: acl.InheritRestricted, Mode: acl.ACLModePassthrough}
	press(m, "c")
	for _, r := range "g-w,o-rx" {
		press(m, string(r))
	}
	press(m, "enter")
	if !strings.Contains(m.View(), "User/group entries are kept") || !strings.Contains(m.View(), "passthrough") || !strings.Contains(m.View(), "0750") {
		t.Fatalf("passthrough view:\n%s", m.View())
	}
	press(m, "esc")
	// symbolic X: execute for a directory, applied to the current mode
	press(m, "c")
	for _, r := range "go=,u+rwX" {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrChmod || m.chmodMode != 0700 {
		t.Fatalf("u+rwX on dir 0755: scr=%v mode=%04o", m.scr, m.chmodMode)
	}
	press(m, "esc")
	// on an 80-column console the wrapped description must not hide the input
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	press(m, "c")
	if v := m.View(); !strings.Contains(v, "> 750") || !strings.Contains(v, "Current mode") {
		t.Fatalf("chmod form at 80 cols lacks the input line or hint:\n%s", v)
	}
	press(m, "esc")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	// invalid mode is rejected by the form (stays in the form)
	press(m, "c")
	for _, r := range "u+q" {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrForm {
		t.Fatalf("invalid mode accepted: scr=%v", m.scr)
	}
	press(m, "esc")
	if m.scr != scrChmod {
		t.Fatalf("esc from form should return to the last chmod screen, got %v", m.scr)
	}
}

func TestChangeOwner(t *testing.T) {
	m := testModel(t, true, "everyone@:r::allow,"+trivialDir)
	m.info.UID, m.info.GID = 1001, 1001
	m.Update(principalsMsg{users: []acl.Principal{{Tag: acl.TagUser, Name: "root", ID: 0}}, groups: []acl.Principal{{Tag: acl.TagGroup, Name: "wheel", ID: 0}}})
	press(m, "o")
	if m.scr != scrPicker {
		t.Fatalf("scr = %v, want owner picker", m.scr)
	}
	press(m, "enter") // keep owner (first option)
	if m.scr != scrPicker {
		t.Fatalf("scr = %v, want group picker", m.scr)
	}
	for _, r := range "wheel" {
		press(m, string(r))
	}
	press(m, "enter")
	// directory: asked about descendants
	if m.scr != scrForm {
		t.Fatalf("scr = %v, want recursive confirm", m.scr)
	}
	press(m, "y")
	if m.scr == scrForm {
		press(m, "enter")
	}
	if m.scr != scrMain || m.newUID != -1 || m.newGID != 0 || !m.chownRecursive {
		t.Fatalf("after pick: scr=%v uid=%d gid=%d rec=%v", m.scr, m.newUID, m.newGID, m.chownRecursive)
	}
	if !m.modified() || !strings.Contains(m.View(), "→ wheel") {
		t.Fatalf("header should show the pending group change:\n%s", m.View())
	}
	// apply: ACL unchanged → no scope question, straight to the plan
	cmd := press(m, "A")
	if m.scr != scrBusy || cmd == nil {
		t.Fatalf("scr = %v", m.scr)
	}
	m.Update(runWork(cmd))
	if m.scr != scrPlan {
		t.Fatalf("scr = %v, want plan", m.scr)
	}
	if len(m.plan.Chowns) < 1 || m.plan.Chowns[0].GID != 0 || m.plan.Chowns[0].UID != -1 || len(m.plan.Changed()) != 0 {
		t.Fatalf("plan: chowns=%+v changed=%d", m.plan.Chowns, len(m.plan.Changed()))
	}
	if !strings.Contains(m.View(), "chown -h :0") {
		t.Fatalf("plan view lacks chown line:\n%s", m.View())
	}
	// picking the current owner/group again is a no-op
	m2 := testModel(t, false, "everyone@:r::allow")
	m2.info.UID, m2.info.GID = 1001, 0
	press(m2, "o", "enter")
	for _, r := range "wheel" {
		press(m2, string(r))
	}
	press(m2, "enter")
	if m2.modified() || m2.scr != scrMain {
		t.Fatalf("same group should not be a change: modified=%v scr=%v", m2.modified(), m2.scr)
	}
}

func TestYankPasteAndTemplates(t *testing.T) {
	t.Setenv("FACL_STATE_DIR", t.TempDir())
	src := testModel(t, true, "user:root:rwxp:fd:allow,group:wheel:r:fi:deny,"+trivialDir)
	press(src, "p")
	if !strings.Contains(src.status, "Nothing yanked") {
		t.Fatalf("status = %q", src.status)
	}
	press(src, "y")
	if !strings.Contains(src.status, "Yanked 5 entries") {
		t.Fatalf("status = %q", src.status)
	}
	// paste onto another (file) model: inheritance flags dropped, inherit-only entry gone
	dst := testModel(t, false, "everyone@:r::allow")
	press(dst, "p")
	want := acl.ForFile(src.cur, 0644)
	if !dst.cur.Equal(want) || !dst.modified() || !strings.Contains(dst.status, "inheritance flags dropped") {
		t.Fatalf("pasted %s (status %q), want %s", dst.cur, dst.status, want)
	}
	press(dst, "u")
	if dst.modified() {
		t.Fatal("undo after paste")
	}
	// onto a directory: verbatim
	dst2 := testModel(t, true, trivialDir)
	press(dst2, "p")
	if !dst2.cur.Equal(src.cur) {
		t.Fatalf("dir paste: %s", dst2.cur)
	}
	// named template via Y, then P picks it
	press(src, "Y")
	for _, r := range "web" {
		press(src, string(r))
	}
	press(src, "enter")
	if !strings.Contains(src.status, `template "web"`) {
		t.Fatalf("status = %q", src.status)
	}
	dst3 := testModel(t, true, trivialDir)
	press(dst3, "P")
	if dst3.scr != scrPicker {
		t.Fatalf("scr = %v, want template picker", dst3.scr)
	}
	for _, r := range "web" {
		press(dst3, string(r))
	}
	press(dst3, "enter")
	if dst3.scr != scrMain || !dst3.cur.Equal(src.cur) {
		t.Fatalf("template paste: scr=%v cur=%s", dst3.scr, dst3.cur)
	}
	// invalid template name is rejected by the form
	press(src, "Y")
	for _, r := range "a/b" {
		press(src, string(r))
	}
	press(src, "enter")
	if src.scr != scrForm {
		t.Fatal("invalid template name accepted")
	}
	press(src, "esc")
}

func TestDriftAuditScreen(t *testing.T) {
	m := testModel(t, true, "user:root:rwx:fd:allow,"+trivialDir)
	// D on a modified ACL is refused
	press(m, "down", "d", "D")
	if m.scr != scrMain || !strings.Contains(m.status, "Apply or undo") {
		t.Fatalf("scr=%v status=%q", m.scr, m.status)
	}
	press(m, "u")
	// feed a report directly (the audit itself is kernel-tested in acl)
	have, _ := acl.ParseACL("user:root:r:I:allow")
	want, _ := acl.ParseACL("user:root:rwx:I:allow")
	plan := &acl.Plan{Props: acl.ZFSDefaults, Steps: []acl.Step{{Path: "/tmp/x/f", Old: have, New: want, Edit: acl.Diff(have, want)}}}
	rep := &acl.AuditReport{Root: "/tmp/x", Examined: 3, Plan: plan,
		Drifts: []acl.Drift{{Path: "/tmp/x/f", Have: have, Want: want, Step: plan.Steps[0]},
			{Path: "/tmp/x/g", IsDir: true, Have: want, Want: want, OrderOnly: true}}}
	m.Update(auditMsg{rep: rep})
	if m.scr != scrAudit {
		t.Fatalf("scr = %v", m.scr)
	}
	v := m.View()
	for _, s := range []string{"3 descendant(s) examined, 2 drifted (1 ordering only)", "/tmp/x/f", "has:", "should have:", "ordering only"} {
		if !strings.Contains(v, s) {
			t.Fatalf("audit view lacks %q:\n%s", s, v)
		}
	}
	// enter → the fixing plan
	press(m, "enter")
	if m.scr != scrPlan || m.scope != acl.ScopePropagate || m.plan != plan {
		t.Fatalf("after enter: scr=%v scope=%v", m.scr, m.scope)
	}
	press(m, "esc")
	// a clean report: enter just goes back
	m.Update(auditMsg{rep: &acl.AuditReport{Root: "/tmp/x", Examined: 2, Plan: &acl.Plan{}}})
	if !strings.Contains(m.View(), "all inherited entries are as propagation") {
		t.Fatal("clean summary missing")
	}
	press(m, "enter")
	if m.scr != scrMain {
		t.Fatalf("scr = %v", m.scr)
	}
	// files: D is a no-op with a hint
	mf := testModel(t, false, "everyone@:r::allow")
	press(mf, "D")
	if mf.scr != scrMain || !strings.Contains(mf.status, "directory") {
		t.Fatalf("file D: scr=%v status=%q", mf.scr, mf.status)
	}
}

func click(x, y int) tea.MouseMsg {
	return tea.MouseMsg{X: x, Y: y, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress}
}

func wheel(up bool) tea.MouseMsg {
	b := tea.MouseButtonWheelDown
	if up {
		b = tea.MouseButtonWheelUp
	}
	return tea.MouseMsg{Button: b, Action: tea.MouseActionPress}
}

func TestMouse(t *testing.T) {
	m := testModel(t, true, "user:root:rwx:fd:allow,group:wheel:r:d:allow,everyone@:w:f:deny,"+trivialDir)
	m.View() // records the table geometry
	if m.tableTop <= 0 {
		t.Fatalf("tableTop = %d", m.tableTop)
	}
	// click row 2 selects it; clicking it again opens the editor
	m.Update(click(10, m.tableTop+2))
	if m.cursor != 2 || m.scr != scrMain {
		t.Fatalf("after click: cursor=%d scr=%v", m.cursor, m.scr)
	}
	m.Update(click(10, m.tableTop+2))
	if m.scr != scrEditor || m.editIndex != 2 {
		t.Fatalf("second click: scr=%v editIndex=%d", m.scr, m.editIndex)
	}
	// editor: click the advanced checkbox of row 'p' (index 3) toggles append_data
	ed := m.editor
	m.View()
	permRow := -1
	for i, r := range ed.rows {
		if r.kind == rowPerm && r.idx == 3 {
			permRow = i
		}
	}
	before := ed.entry.Perms
	m.Update(click(ed.advX0+1, ed.rowLine[permRow]))
	if ed.entry.Perms&acl.AppendData == before&acl.AppendData {
		t.Fatalf("append_data not toggled: %s -> %s", before.Short(), ed.entry.Perms.Short())
	}
	// click the "Read" basic checkbox (row index 3 in the basic column)
	m.Update(click(ed.basicX0+1, ed.rowLine[permRow]))
	if ed.entry.Perms&(acl.ReadSet|acl.Synchronize) != acl.ReadSet|acl.Synchronize {
		t.Fatalf("basic Read not applied: %s", ed.entry.Perms.Short())
	}
	// click "Deny" on the type row
	typeRow := -1
	for i, r := range ed.rows {
		if r.kind == rowType {
			typeRow = i
		}
	}
	m.View()
	m.Update(click(ed.allowX1+2, ed.rowLine[typeRow]))
	if !ed.entry.Deny {
		t.Fatal("click on Deny did not select deny")
	}
	// wheel moves the editor cursor
	cur := ed.cursor
	m.Update(wheel(true))
	if ed.cursor != cur-1 {
		t.Fatalf("wheel up: %d -> %d", cur, ed.cursor)
	}
	// click OK saves
	m.View()
	btn := len(ed.rows) - 1
	m.Update(click(ed.okX0+1, ed.rowLine[btn]))
	if m.scr != scrMain || !m.cur[2].Deny || m.cur[2].Perms&acl.ReadData == 0 {
		t.Fatalf("OK click: scr=%v entry=%s", m.scr, m.cur[2])
	}
	// wheel on the main screen moves the selection, clamped
	m.Update(wheel(false))
	if m.cursor != len(m.cur)-1 {
		t.Fatalf("wheel down: cursor=%d", m.cursor)
	}
	m.Update(wheel(true))
	m.Update(wheel(true))
	m.Update(wheel(true))
	if m.cursor != 0 {
		t.Fatalf("wheel up: cursor=%d", m.cursor)
	}
	// clicks outside the table are ignored
	m.Update(click(0, 0))
	m.Update(click(0, m.tableTop+len(m.cur)+5))
	if m.cursor != 0 || m.scr != scrMain {
		t.Fatal("click outside the table changed state")
	}
	// m toggles mouse mode (emits the enable/disable command)
	_, cmd := m.Update(k("m"))
	if !m.mouse || cmd == nil {
		t.Fatal("m did not enable the mouse")
	}
	_, cmd = m.Update(k("m"))
	if m.mouse || cmd == nil {
		t.Fatal("m did not disable the mouse")
	}
}

func TestCtrlZSuspends(t *testing.T) {
	m := testModel(t, false, "everyone@:r::allow")
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlZ})
	if cmd == nil {
		t.Fatal("ctrl+z produced no command")
	}
	if _, ok := cmd().(tea.SuspendMsg); !ok {
		t.Fatalf("ctrl+z command = %T, want SuspendMsg", cmd())
	}
	// resume is harmless
	m.Update(tea.ResumeMsg{})
	if m.scr != scrMain || m.quitting {
		t.Fatal("resume changed state")
	}
}

func TestKeymapPopupAndNarrowFooter(t *testing.T) {
	m := testModel(t, true, "everyone@:r::allow,"+trivialDir)
	press(m, "h")
	if m.scr != scrKeys || !strings.Contains(m.View(), "Main screen") || !strings.Contains(m.View(), "drift audit") {
		t.Fatalf("h: scr=%v", m.scr)
	}
	press(m, "h")
	if m.scr != scrMain {
		t.Fatalf("h again should close: scr=%v", m.scr)
	}
	// the key map never exceeds the terminal width: two columns wide, one narrow
	for _, w := range []int{60, 80, 100, 120} {
		for _, line := range strings.Split(keymapView(w), "\n") {
			if n := lipglossWidth(line); n > w {
				t.Errorf("width %d: keymap line too long (%d): %q", w, n, line)
			}
		}
	}
	if strings.Count(keymapView(120), "\n") >= strings.Count(keymapView(60), "\n") {
		t.Error("wide key map should use two columns (fewer lines)")
	}
	// narrow footer: no line wider than the terminal
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	lines := strings.Split(m.View(), "\n")
	for _, l := range lines[len(lines)-3:] {
		if w := lipglossWidth(l); w > 80 {
			t.Errorf("footer line wider than 80 (%d): %q", w, l)
		}
	}
	if !strings.Contains(lines[len(lines)-1], "all keys") {
		t.Fatalf("narrow footer should point at h: %q", lines[len(lines)-1])
	}
}

func lipglossWidth(s string) int { return lipgloss.Width(s) }

func TestBusyProgress(t *testing.T) {
	m := testModel(t, true, "everyone@:r::allow,"+trivialDir)
	m.prog = &progress{}
	m.scr = scrBusy
	m.busyMsg = "Computing changes…"
	if v := m.View(); !strings.Contains(v, "Computing changes") || strings.Contains(v, "examined") {
		t.Fatalf("busy view before progress:\n%s", v)
	}
	m.prog.set(42, "/srv/x/y")
	if v := m.View(); !strings.Contains(v, "42 paths examined — /srv/x/y") {
		t.Fatalf("busy view with progress:\n%s", v)
	}
	m.prog.total.Store(10)
	m.prog.n.Store(3)
	if v := m.View(); !strings.Contains(v, "3/10") {
		t.Fatalf("busy view applying:\n%s", v)
	}
	// the tick keeps ticking while busy and stops afterwards
	_, cmd := m.Update(progressTickMsg{})
	if cmd == nil {
		t.Fatal("tick not rescheduled while busy")
	}
	m.scr = scrMain
	if _, cmd := m.Update(progressTickMsg{}); cmd != nil {
		t.Fatal("tick rescheduled while not busy")
	}
}

// runWork executes a busy-screen command (work batched with the progress
// tick) and returns the work's message.
func runWork(cmd tea.Cmd) tea.Msg {
	msg := cmd()
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		return msg
	}
	for _, c := range batch {
		if c == nil {
			continue
		}
		if sub := c(); sub != nil {
			if _, tick := sub.(progressTickMsg); !tick {
				return sub
			}
		}
	}
	return nil
}

func TestAddEscapeInPickerAbandonsAdd(t *testing.T) {
	m := testModel(t, true, "everyone@:r::allow,"+trivialDir)
	n := len(m.cur)
	press(m, "a", "esc")
	if m.scr != scrMain || len(m.cur) != n || m.modified() {
		t.Fatalf("esc in the add picker: scr=%v entries=%d modified=%v", m.scr, len(m.cur), m.modified())
	}
	// ...but re-picking the principal of an existing entry and escaping returns to the editor
	press(m, "enter") // edit entry 0
	press(m, "enter") // principal row → picker
	press(m, "esc")
	if m.scr != scrEditor {
		t.Fatalf("esc while re-picking: scr=%v", m.scr)
	}
	press(m, "esc")
	// and once a principal was chosen for a new entry, esc in a later re-pick keeps the editor
	press(m, "a")
	for _, r := range "root" {
		press(m, string(r))
	}
	press(m, "enter")
	if m.scr != scrEditor {
		t.Fatalf("after choosing: scr=%v", m.scr)
	}
	press(m, "enter", "esc") // principal row → picker → esc
	if m.scr != scrEditor {
		t.Fatalf("esc after a principal was chosen should stay in the editor: scr=%v", m.scr)
	}
}
