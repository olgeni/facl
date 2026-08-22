package ui

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"

	"github.com/olgeni/facl/acl"
)

const manualPrincipal = "\x00manual"

// form is a one-group huh form that remembers its group so resize can fix
// the group's height: huh sizes the group's viewport once, when the group is
// built at huh's default width, so a description that wraps at the real
// width would otherwise push the field below the bottom of the viewport.
type form struct {
	*huh.Form
	group *huh.Group
}

func newForm(fields ...huh.Field) *form {
	km := huh.NewDefaultKeyMap()
	km.Quit = key.NewBinding(key.WithKeys("esc", "ctrl+c"), key.WithHelp("esc", "cancel"))
	g := huh.NewGroup(fields...)
	return &form{Form: huh.NewForm(g).WithTheme(huhTheme()).WithKeyMap(km).WithShowHelp(true), group: g}
}

// resize sets the form width and recomputes the height for it.
func (f *form) resize(width int) {
	f.Form.WithWidth(width)
	h := lipgloss.Height(f.group.Content())
	for _, s := range []string{f.group.Header(), f.group.Footer()} {
		if s != "" {
			h += lipgloss.Height(s)
		}
	}
	f.Form.WithHeight(h)
}

// manualPrincipalForm asks for a principal spec and validates it.
func manualPrincipalForm(value *string) *form {
	in := huh.NewInput().
		Title("Principal").
		Description("owner@, group@, everyone@, user:NAME, u:NAME, group:NAME, g:NAME, user:UID or group:GID").
		Placeholder("user:bob").
		Value(value).
		Validate(func(s string) error {
			_, err := acl.ParsePrincipal(s)
			return err
		})
	return newForm(in)
}

// scopeForm asks how far a change to a directory should reach.
func scopeForm(path string, value *int) *form {
	sel := huh.NewSelect[int]().
		Title("Apply changes to "+path).
		Description("How far should the new ACL reach?").
		Options(
			huh.NewOption("This folder only", int(acl.ScopeThisOnly)),
			huh.NewOption("This folder, and propagate inheritable entries to existing children\n"+
				"    (rewrites the inherited [I] entries of every descendant; their explicit entries are kept)", int(acl.ScopePropagate)),
			huh.NewOption("This folder, and replace all child permission entries\n"+
				"    (every descendant gets: inherited entries + trivial entries from its mode; explicit entries are dropped)", int(acl.ScopeReplace)),
		).
		Value(value)
	return newForm(sel)
}

// confirmForm is a yes/no question.
func confirmForm(title, desc string, value *bool) *form {
	c := huh.NewConfirm().Title(title).Description(desc).Affirmative("Yes").Negative("No").Value(value)
	return newForm(c)
}

// inheritanceForm offers the Windows "Disable inheritance" choices.
func inheritanceForm(n int, value *int) *form {
	sel := huh.NewSelect[int]().
		Title("Inheritance").
		Description(fmt.Sprintf("%d inherited entries (I flag) in this ACL.", n)).
		Options(
			huh.NewOption("Convert inherited entries into explicit entries (clear the I flag)", 1),
			huh.NewOption("Remove all inherited entries from this ACL", 2),
			huh.NewOption("Cancel", 0),
		).
		Value(value)
	return newForm(sel)
}

// principalFromChoice turns a picker value into an entry with principal set.
func principalFromChoice(s string) (acl.Entry, error) {
	return acl.ParsePrincipal(strings.TrimSpace(s))
}

// manualIdentityForm asks for a user/group spec and validates it.
func manualIdentityForm(value *string) *form {
	in := huh.NewInput().
		Title("User or group").
		Description("user:NAME, group:NAME, user:UID, group:GID (or just a user name)").
		Placeholder("user:bob").
		Value(value).
		Validate(func(s string) error {
			_, err := acl.IdentityFor(s)
			return err
		})
	return newForm(in)
}

// chmodForm asks for a mode (octal or symbolic) to preview.
func chmodForm(cur string, mode fs.FileMode, isDir bool, value *string) *form {
	in := huh.NewInput().
		Title("Preview chmod").
		Description("Octal (750) or chmod(1) symbolic (u+rwX, go-w, a=rx, g=u). Current mode: " + cur).
		Placeholder("750").
		Value(value).
		Validate(func(s string) error {
			_, err := acl.ParseMode(s, mode, isDir)
			return err
		})
	return newForm(in)
}

const keepValue = "\x00keep"

// manualNameForm asks for a user or group name/id and validates it.
func manualNameForm(what string, lookup func(string) (int, error), value *string) *form {
	in := huh.NewInput().
		Title(what).
		Placeholder("name or numeric id").
		Value(value).
		Validate(func(s string) error {
			_, err := lookup(s)
			return err
		})
	return newForm(in)
}

// templateNameForm asks for a template name.
func templateNameForm(value *string) *form {
	in := huh.NewInput().
		Title("Save ACL as template").
		Description("Letters, digits, . _ - (stored in the facl state dir, usable with setfacl -M).").
		Placeholder("web-project").
		Value(value).
		Validate(func(s string) error {
			_, err := acl.TemplatePath(s)
			return err
		})
	return newForm(in)
}
