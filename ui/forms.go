package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/huh"

	"github.com/olgeni/facl/acl"
)

const manualPrincipal = "\x00manual"

func newForm(fields ...huh.Field) *huh.Form {
	km := huh.NewDefaultKeyMap()
	km.Quit = key.NewBinding(key.WithKeys("esc", "ctrl+c"), key.WithHelp("esc", "cancel"))
	return huh.NewForm(huh.NewGroup(fields...)).WithTheme(huhTheme()).WithKeyMap(km).WithShowHelp(true)
}

// principalForm builds the "Select a principal" picker.
func principalForm(users, groups []acl.Principal, value *string) *huh.Form {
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
func manualPrincipalForm(value *string) *huh.Form {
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
func scopeForm(path string, value *int) *huh.Form {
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
func confirmForm(title, desc string, value *bool) *huh.Form {
	c := huh.NewConfirm().Title(title).Description(desc).Affirmative("Yes").Negative("No").Value(value)
	return newForm(c)
}

// inheritanceForm offers the Windows "Disable inheritance" choices.
func inheritanceForm(n int, value *int) *huh.Form {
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
func identityForm(users, groups []acl.Principal, value *string) *huh.Form {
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
func manualIdentityForm(value *string) *huh.Form {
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
func chmodForm(cur string, isDir bool, value *string) *huh.Form {
	in := huh.NewInput().
		Title("Preview chmod").
		Description("Mode as for chmod(1): octal (750) or symbolic (u+w,go-rwx, a=rx). Current mode: " + cur).
		Placeholder("750").
		Value(value).
		Validate(func(s string) error {
			_, err := acl.ParseMode(s, 0, isDir)
			return err
		})
	return newForm(in)
}
