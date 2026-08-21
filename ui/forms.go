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

// principalForm builds the "Select a principal" picker.
func principalForm(users, groups []acl.Principal, value *string) *form {
	opts := []huh.Option[string]{
		huh.NewOption("owner@      — the file's owner", "owner@"),
		huh.NewOption("group@      — the file's owning group", "group@"),
		huh.NewOption("everyone@   — everyone (including owner and group)", "everyone@"),
		huh.NewOption("» Type a principal manually (user:NAME, group:NAME, user:UID, group:GID)…", manualPrincipal),
	}
	for _, u := range users {
		opts = append(opts, huh.NewOption(fmt.Sprintf("user:%-20s (uid %d)", u.Name, u.ID), "user:"+u.Name))
	}
	for _, g := range groups {
		opts = append(opts, huh.NewOption(fmt.Sprintf("group:%-19s (gid %d)", g.Name, g.ID), "group:"+g.Name))
	}
	opts = frontload(opts, *value)
	sel := huh.NewSelect[string]().
		Title("Select a principal").
		Description("Type to filter. owner@/group@/everyone@ are the NFSv4 special principals.").
		Options(opts...).
		Filtering(true).
		Height(16).
		Value(value)
	return newForm(sel)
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

// identityForm picks the user or group whose effective access to show.
func identityForm(users, groups []acl.Principal, value *string) *form {
	opts := []huh.Option[string]{
		huh.NewOption("» Type a user or group manually (user:NAME, group:NAME, user:UID, group:GID)…", manualPrincipal),
	}
	for _, u := range users {
		opts = append(opts, huh.NewOption(fmt.Sprintf("user:%-20s (uid %d)", u.Name, u.ID), "user:"+u.Name))
	}
	for _, g := range groups {
		opts = append(opts, huh.NewOption(fmt.Sprintf("group:%-19s (gid %d)", g.Name, g.ID), "group:"+g.Name))
	}
	opts = frontload(opts, *value)
	sel := huh.NewSelect[string]().
		Title("Effective access for…").
		Description("Type to filter. A user is evaluated with all of its groups; a group as a member of that group only.").
		Options(opts...).
		Filtering(true).
		Height(16).
		Value(value)
	return newForm(sel)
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

// frontload moves the option whose value is cur to the top of the list.
// huh's Select keeps the cursor *index* while filtering (it only clamps it
// to the number of matches), so a cursor that starts at index 2 lands on the
// second match rather than the first, scrolling the first one out of view.
// Starting at index 0 makes filtering always land on the first match.
func frontload(opts []huh.Option[string], cur string) []huh.Option[string] {
	for i, o := range opts {
		if i > 0 && o.Value == cur {
			out := make([]huh.Option[string], 0, len(opts))
			out = append(out, o)
			out = append(out, opts[:i]...)
			return append(out, opts[i+1:]...)
		}
	}
	return opts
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

// ownerForm picks a new owner ("keep" leaves it unchanged).
func ownerForm(users []acl.Principal, cur string, value *string) *form {
	opts := []huh.Option[string]{
		huh.NewOption("(keep current owner: "+cur+")", keepValue),
		huh.NewOption("» Type a user manually (NAME or UID)…", manualPrincipal),
	}
	for _, u := range users {
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-26s (uid %d)", u.Name, u.ID), u.Name))
	}
	sel := huh.NewSelect[string]().
		Title("Change owner").
		Description("Type to filter. Changing the owner to another user requires root.").
		Options(frontload(opts, *value)...).
		Filtering(true).
		Height(14).
		Value(value)
	return newForm(sel)
}

// groupForm picks a new group ("keep" leaves it unchanged).
func groupForm(groups []acl.Principal, cur string, value *string) *form {
	opts := []huh.Option[string]{
		huh.NewOption("(keep current group: "+cur+")", keepValue),
		huh.NewOption("» Type a group manually (NAME or GID)…", manualPrincipal),
	}
	for _, g := range groups {
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-26s (gid %d)", g.Name, g.ID), g.Name))
	}
	sel := huh.NewSelect[string]().
		Title("Change group").
		Description("Type to filter. Without root you can only pick one of your own groups.").
		Options(frontload(opts, *value)...).
		Filtering(true).
		Height(14).
		Value(value)
	return newForm(sel)
}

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

// templatePickerForm lists saved templates (incl. the yank register).
func templatePickerForm(ts []*acl.Template, value *string) *form {
	var opts []huh.Option[string]
	for _, t := range ts {
		desc := fmt.Sprintf("%d entries", len(t.Entries))
		if t.From != "" {
			desc += ", from " + t.From
		}
		if !t.Saved.IsZero() {
			desc += ", " + t.Saved.Format("2006-01-02 15:04")
		}
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-16s %s", t.Name, desc), t.Name))
	}
	sel := huh.NewSelect[string]().
		Title("Paste template").
		Description("Type to filter. The ACL replaces the current edit (undo with u); files get it without inheritance flags.").
		Options(frontload(opts, *value)...).
		Filtering(true).
		Height(14).
		Value(value)
	return newForm(sel)
}
