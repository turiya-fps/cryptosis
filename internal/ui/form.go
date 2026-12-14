package ui

import (
	"context"
	"slices"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// runForm runs a form outside accessible mode. terminal says where it draws
// (tea.WithOutput); tests add scripted input. Input is otherwise left to
// bubbletea, which falls back to /dev/tty when stdin is not a terminal.
// bubbletea's own signal handler is off: it would end the form on SIGTERM as
// if submitted (QuitMsg), so the session's screen handles signals instead.
func runForm(ctx context.Context, f *huh.Form, terminal ...tea.ProgramOption) error {
	// WithProgramOptions replaces huh's defaults, output included.
	f.WithProgramOptions(append(terminal, tea.WithoutSignalHandler(), tea.WithFilter(abortFilter(f.GetFocusedField)))...)
	return f.RunWithContext(ctx)
}

// abortFilter lets Esc leave a form, and makes leaving erase it, as
// submitting does.
//   - huh ends an aborted form with an interrupt, which bubbletea treats as a
//     kill and so skips the final render that would draw the form's empty
//     view. As a quit it is drawn; huh still returns ErrUserAborted, as the
//     form marks itself aborted.
//   - Esc becomes Ctrl-C, huh's abort key, unless the focused field uses Esc
//     itself (a select's filter). huh checks its abort key before the field
//     sees a key, so Esc can't simply be added to it.
//
// focused is called on bubbletea's event loop, as the form's Update is.
func abortFilter(focused func() huh.Field) func(tea.Model, tea.Msg) tea.Msg {
	return func(_ tea.Model, msg tea.Msg) tea.Msg {
		switch msg := msg.(type) {
		case tea.InterruptMsg:
			return tea.QuitMsg{}
		case tea.KeyPressMsg:
			if msg.Code == tea.KeyEscape && msg.Mod == 0 && !usesEsc(focused()) {
				return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
			}
		}
		return msg
	}
}

// usesEsc reports whether a field has Esc bound right now. huh enables a
// binding only while it applies, such as a select's filter keys.
func usesEsc(field huh.Field) bool {
	for _, binding := range field.KeyBinds() {
		if binding.Enabled() && slices.Contains(binding.Keys(), "esc") {
			return true
		}
	}
	return false
}
