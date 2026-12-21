// Package ui is the interactive front-end: short-lived huh forms in a loop,
// with gpg run between forms so pinentry gets a clean terminal.
//
// Untrusted text (user IDs, gpg output, config values) is printed only through
// sanitize, and never placed in huh Note descriptions, which interpret markdown.
package ui

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/clipboard"
	"github.com/turiya-fps/cryptosis/internal/config"
	"github.com/turiya-fps/cryptosis/internal/gpg"
	"github.com/turiya-fps/cryptosis/internal/sanitize"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// Startup is everything detected before the menu opens.
type Startup struct {
	AppVersion     string
	Runner         *gpg.Runner
	GPG            gpg.Info
	ConfigWarnings []gpg.ConfigWarning
	ConfigCheckErr error // gpg.conf could not be checked
	Config         config.Config
	ConfigPath     string
}

// App holds UI state for one session.
type App struct {
	Startup
	out       io.Writer
	in        io.Reader          // terminal input for the plaintext viewer
	clipboard *clipboard.Manager // nil when clipboard support is unavailable
	screen    *screen.Screen     // the session's terminal; nil in tests
	keyring   *keyring           // session cache; nil until listed or after a change
	// pqUnreadableWarned holds the keys already warned about: gpg can't read
	// their Kyber subkey (listSecretKeys). Once per session, as the keyring
	// reloads after every change.
	pqUnreadableWarned map[string]bool
}

// New returns an App writing to out.
func New(startup Startup, out io.Writer) *App {
	return &App{Startup: startup, out: newSpacingWriter(out)}
}

// SetInput sets the reader used for full-screen prompts (the main terminal).
func (a *App) SetInput(in io.Reader) { a.in = in }

// SetClipboard enables clipboard input and output.
func (a *App) SetClipboard(manager *clipboard.Manager) { a.clipboard = manager }

// SetScreen sets the session's terminal: forms and gpg runs then finish
// before a signal ends the session, and the screen follows accessible mode.
func (a *App) SetScreen(s *screen.Screen) { a.screen = s }

type menuItem int

const (
	menuKeys menuItem = iota
	menuCrypt
	menuSignVerify
	menuKeyserver
	menuPostQuantum
	menuSettings
	menuQuit
)

// Run shows the banner and the main menu until the user quits.
func (a *App) Run(ctx context.Context) error {
	a.printBanner()
	for {
		choice, err := a.chooseMainMenu()
		if errors.Is(err, huh.ErrUserAborted) || choice == menuQuit {
			return nil
		}
		if err != nil {
			return err
		}
		if err := a.dispatch(ctx, choice); err != nil {
			a.printError(err)
		}
		// Every action below the main menu has a heading of its own, which
		// replaces one left pending. Settings has none.
		a.dropHeading()
	}
}

func (a *App) chooseMainMenu() (menuItem, error) {
	var choice menuItem
	menu := huh.NewSelect[menuItem]().
		Title("cryptosis").
		Options(
			huh.NewOption("Keys", menuKeys),
			huh.NewOption("Encrypt & decrypt", menuCrypt),
			huh.NewOption("Sign & verify", menuSignVerify),
			huh.NewOption("Keyserver / WKD", menuKeyserver),
			huh.NewOption("gpg & post-quantum", menuPostQuantum),
			huh.NewOption("Settings", menuSettings),
			huh.NewOption("Quit", menuQuit),
		).
		Value(&choice)
	err := a.newForm(huh.NewGroup(menu)).Run()
	return choice, err
}

func (a *App) dispatch(ctx context.Context, choice menuItem) error {
	switch choice {
	case menuKeys:
		return a.runKeys(ctx)
	case menuCrypt:
		return a.runCrypt(ctx)
	case menuSignVerify:
		return a.runFiles(ctx)
	case menuKeyserver:
		return a.runKeyserver(ctx)
	case menuPostQuantum:
		return a.runPostQuantum(ctx)
	case menuSettings:
		return a.runSettings()
	default:
		fmt.Fprintln(a.out, "Not implemented yet.")
		return nil
	}
}

func (a *App) showGPGVersion(ctx context.Context) error {
	result, ran, err := a.confirmAndRun(ctx, gpg.VersionCommand())
	if err != nil || !ran {
		return err
	}
	a.printGPGOutput(string(result.Stdout))
	return nil
}

// titleArt opens the session. Embedded rather than a string literal, as it
// contains backquotes.
//
//go:embed banner.txt
var titleArt string

// printBanner opens the session, and pins its compact header: the art's
// wordmark, the info lines and a row for gpg.conf warnings, which the
// screen shows in place of the banner once the session outgrows the window.
func (a *App) printBanner() {
	if !a.Config.AccessibleMode { // a screen reader would spell the art out
		fmt.Fprintln(a.out, titleArt)
	}
	info := []string{
		"cryptosis " + a.AppVersion,
		fmt.Sprintf("gpg:    %s (%s)", sanitize.Line(a.GPG.Bin), a.GPG.Version),
		"config: " + sanitize.Line(a.ConfigPath),
	}
	var warnings []string
	if a.ConfigCheckErr != nil {
		warnings = append(warnings, "warning: could not check gpg.conf: "+sanitize.Line(a.ConfigCheckErr.Error()))
	}
	for _, warning := range a.ConfigWarnings {
		warnings = append(warnings, fmt.Sprintf("warning: %s sets %q: %s",
			sanitize.Line(warning.File), sanitize.Line(warning.Option), warning.Risk))
	}
	for _, line := range info {
		fmt.Fprintln(a.out, line)
	}
	// The header stands for the banner printed before it is pinned. Several
	// warnings, which its row 7 only counts, are printed after, so they stay
	// in full at the start of the session.
	several := len(warnings) > 1
	if several {
		a.pinHeader(info, warnings)
	}
	for _, line := range warnings {
		fmt.Fprintln(a.out, line)
	}
	fmt.Fprintln(a.out)
	if !several {
		a.pinHeader(info, warnings)
	}
}

// pinHeader pins the compact header, which stands for the banner so far.
func (a *App) pinHeader(info, warnings []string) {
	if a.screen == nil {
		return
	}
	art := strings.Split(strings.TrimRight(titleArt, "\n"), "\n")
	wordmark := art[len(art)-3:]
	a.screen.Pin(slices.Concat(wordmark, info, []string{warningRow(warnings)}))
}

// warningRow is the pinned header's row for the gpg.conf warnings: the
// warning itself, or a summary when there are several.
func warningRow(warnings []string) string {
	switch len(warnings) {
	case 0:
		return ""
	case 1:
		return warnings[0]
	default:
		return fmt.Sprintf("warning: gpg.conf: %d warnings, in full at the start of the session", len(warnings))
	}
}

func (a *App) printError(err error) {
	fmt.Fprintf(a.out, "error: %s%s\n\n", sanitize.Line(err.Error()), fileAccessHint(runtime.GOOS, err))
}

// fileAccessHint explains EPERM on macOS, where privacy protection (TCC)
// blocks folders such as Downloads or Desktop for a terminal app that was
// not granted access: stat works, but open and readdir fail with EPERM.
func fileAccessHint(goos string, err error) string {
	if goos != "darwin" || !errors.Is(err, syscall.EPERM) {
		return ""
	}
	return " (macOS privacy settings may block this folder for your terminal app: " +
		"System Settings → Privacy & Security → Files & Folders)"
}

// newForm starts every prompt after a blank line, apart from the output
// before it.
func (a *App) newForm(groups ...*huh.Group) prompt {
	a.blankLine()
	accessible := a.Config.AccessibleMode
	return prompt{Form: huh.NewForm(groups...).WithAccessible(accessible), out: a.out, accessible: accessible, screen: a.screen}
}
