package ui

import (
	"context"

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
	f.WithProgramOptions(append(terminal, tea.WithoutSignalHandler(), tea.WithFilter(abortFilter))...)
	return f.RunWithContext(ctx)
}

// abortFilter makes leaving a form erase it, as submitting does. huh ends an
// aborted form with an interrupt, which bubbletea treats as a kill and so
// skips the final render that would draw the form's empty view. As a quit it
// is drawn; huh still returns ErrUserAborted, as the form marks itself aborted.
func abortFilter(_ tea.Model, msg tea.Msg) tea.Msg {
	if _, ok := msg.(tea.InterruptMsg); ok {
		return tea.QuitMsg{}
	}
	return msg
}
