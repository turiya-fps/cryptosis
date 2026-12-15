package ui

import (
	"context"
	"errors"
	"fmt"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

// confirmAndRun prints the exact gpg command, asks for confirmation (default
// No) and runs it. ran is false when the user declined.
func (a *App) confirmAndRun(ctx context.Context, cmd gpg.Command) (result gpg.Result, ran bool, err error) {
	a.printPreview(cmd)

	confirmed, err := a.askConfirm("Run this command?", false)
	if errors.Is(err, huh.ErrUserAborted) || (err == nil && !confirmed) {
		fmt.Fprintln(a.out, "Cancelled.")
		return gpg.Result{}, false, nil
	}
	if err != nil {
		return gpg.Result{}, false, err
	}

	result, err = a.runGPG(ctx, cmd)
	if err != nil {
		return result, true, err
	}
	if result.ExitCode != 0 {
		a.printGPGFailure(result)
	}
	return result, true, nil
}

// runGPG runs a gpg command as a foreground command of the session: gpg
// handles Ctrl-C (its forwarder cancels pinentry), and SIGTERM or SIGHUP
// stop it before the session exits. A curses pinentry switches the terminal
// back to the normal screen when it closes, so the session enters the
// alternate screen again after one. A pinentry window may open without
// focus, so the session says where to type.
func (a *App) runGPG(ctx context.Context, cmd gpg.Command) (gpg.Result, error) {
	cmd = cmd.WithPinentryNotice(func() { fmt.Fprintln(a.out, pinentryWindowNotice) })
	if a.screen == nil {
		return a.Runner.Run(ctx, cmd)
	}
	var result gpg.Result
	err := a.screen.ForegroundCommand(ctx, func(ctx context.Context) error {
		var err error
		result, err = a.Runner.Run(ctx, cmd)
		return err
	})
	if result.Status.CursesPinentry() {
		a.screen.Reenter()
	}
	return result, err
}

// printPreview writes the command as plain text: huh would wrap or restyle it.
// QuoteArgv output is terminal-safe and pastes back into a shell unchanged.
func (a *App) printPreview(cmd gpg.Command) {
	a.blankLine()
	fmt.Fprintf(a.out, "%s\n\n  %s\n", cmd.Label(), a.Runner.Preview(cmd))
	hasConfigWarnings := len(a.ConfigWarnings) > 0
	if hasConfigWarnings {
		fmt.Fprintln(a.out, "Note: your gpg.conf settings shown at startup also apply.")
	}
}

func (a *App) printGPGFailure(result gpg.Result) {
	fmt.Fprintf(a.out, "gpg failed (exit code %d)\n", result.ExitCode)
	a.printGPGOutput(string(result.Stderr))
	if result.Status.HasErrorCode(gpg.ErrMissingEnvvar) {
		fmt.Fprintln(a.out, missingEnvvarHint)
	}
}

const pinentryWindowNotice = "Enter the passphrase in the pinentry window. It may open without focus."

const missingEnvvarHint = "Hint: pinentry could not start, often because your terminal type has no terminfo entry here\n" +
	"(e.g. over ssh). Try running cryptosis with TERM=xterm-256color."

func (a *App) askConfirm(title string, defaultValue bool) (bool, error) {
	confirmed := defaultValue
	field := huh.NewConfirm().Title(title).Affirmative("Yes").Negative("No").Value(&confirmed)
	err := a.newForm(huh.NewGroup(field)).Run()
	return confirmed, err
}
