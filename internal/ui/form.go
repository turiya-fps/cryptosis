package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/screen"
)

// runForm runs a form outside accessible mode, through the session's screen,
// which draws it below the session's history and scrolls that history.
// terminal says where it draws (tea.WithOutput); tests add scripted input.
// Input is otherwise left to bubbletea, which falls back to /dev/tty when
// stdin is not a terminal. It stands in for huh's own runner, which owns its
// program: Esc leaves as Ctrl-C does, and leaving returns ErrUserAborted.
// The form must have a group.
func runForm(ctx context.Context, s *screen.Screen, f *huh.Form, terminal ...tea.ProgramOption) error {
	f.SubmitCmd = tea.Quit
	f.CancelCmd = tea.Interrupt // abortFilter makes it a quit, so the form is erased
	err := s.RunForm(ctx, huhForm{f}, abortFilter(f.GetFocusedField), terminal...)
	if f.State == huh.StateAborted || errors.Is(err, tea.ErrInterrupted) {
		return huh.ErrUserAborted
	}
	if err != nil {
		return fmt.Errorf("run form: %w", err)
	}
	return nil
}

// huhForm is a huh form as the screen runs it: Update keeps its state in
// the form itself.
type huhForm struct{ *huh.Form }

func (f huhForm) Update(msg tea.Msg) tea.Cmd {
	_, cmd := f.Form.Update(msg)
	return cmd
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
