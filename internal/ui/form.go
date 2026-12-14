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
	f.WithProgramOptions(append(terminal, tea.WithoutSignalHandler())...)
	return f.RunWithContext(ctx)
}
