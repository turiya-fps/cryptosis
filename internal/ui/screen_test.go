package ui

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/turiya-fps/cryptosis/internal/config"
	"github.com/turiya-fps/cryptosis/internal/gpg"
	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

const (
	enterAlt    = "\x1b[?1049h\x1b[H\x1b[2J"
	leaveAlt    = "\x1b[H\x1b[2J\x1b[?1049l"
	clearScreen = "\x1b[H\x1b[2J"
)

// newSessionApp returns an App in a session on the alternate screen, whose
// terminal output is the returned buffer.
func newSessionApp(t *testing.T, runner *gpg.Runner) (*App, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	scr := screen.New(&out, nil, nil)
	scr.Enter()
	configDir := t.TempDir()
	if err := os.Chmod(configDir, 0o700); err != nil { // config.Save refuses a group-writable dir
		t.Fatal(err)
	}
	app := New(Startup{Runner: runner, Config: config.Default(), ConfigPath: filepath.Join(configDir, "config.json")}, scr)
	app.SetScreen(scr)
	return app, &out
}

// The alternate screen cannot nest: in a session already on it, the viewer
// clears the screen before and after the text instead.
func TestShowOnScreenInSessionClearsInsteadOfNesting(t *testing.T) {
	app, out := newSessionApp(t, nil)
	app.SetInput(strings.NewReader("\n"))

	if err := app.showOnScreen("secret line\n", "Decrypted:"); err != nil {
		t.Fatal(err)
	}

	want := enterAlt + clearScreen + "Decrypted:\n\nsecret line\n\n" +
		"\n[sanitized view; control characters removed — press Enter to clear]" + clearScreen
	if got := out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

// Turning accessible mode on leaves the alternate screen at once, so a
// screen reader reads the normal screen; turning it off enters it again.
func TestAccessibleModeSwitchesScreens(t *testing.T) {
	app, out := newSessionApp(t, nil)
	on := app.Config
	on.AccessibleMode = true
	off := on
	off.AccessibleMode = false
	other := off
	other.ArmorFiles = !other.ArmorFiles

	steps := []struct {
		name       string
		config     config.Config
		want       string
		wantActive bool
	}{
		{"on", on, leaveAlt + "Saved.\n", false},
		{"off", off, enterAlt + "Saved.\n", true},
		{"other setting", other, "Saved.\n", true},
	}
	for _, step := range steps {
		out.Reset()

		if err := app.saveConfig(step.config); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}

		if got := out.String(); got != step.want {
			t.Errorf("%s: output = %q, want %q", step.name, got, step.want)
		}
		if got := app.screen.Active(); got != step.wantActive {
			t.Errorf("%s: on the alternate screen = %v, want %v", step.name, got, step.wantActive)
		}
	}
}

// A curses pinentry closing switches the terminal back to the normal
// screen (endwin), so after it the session enters the alternate screen again.
func TestRunGPGReentersAfterCursesPinentry(t *testing.T) {
	tests := []struct {
		flavor string
		want   string
	}{
		{"curses", enterAlt + enterAlt},
		{"gnome3:curses", enterAlt + enterAlt},
		{"gnome3", enterAlt + "Enter the passphrase in the pinentry window. It may open without focus.\n"},
	}
	for _, tt := range tests {
		t.Run(tt.flavor, func(t *testing.T) {
			app, out := newSessionApp(t, fakePinentryGPG(t, tt.flavor))

			result, err := app.runGPG(t.Context(), gpg.VersionCommand())

			if err != nil || result.ExitCode != 0 {
				t.Fatalf("runGPG = exit %d, %v", result.ExitCode, err)
			}
			if got := out.String(); got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
		})
	}
}

// A pinentry window may open without focus (Wayland), so the user is told
// where to type. A terminal pinentry is where the user already types.
func TestRunGPGNoticesPinentryWindow(t *testing.T) {
	const notice = "Enter the passphrase in the pinentry window. It may open without focus.\n"
	tests := []struct {
		flavor string
		want   int // times shown
	}{
		{"qt5", 1},
		{"gnome3", 1},
		{"curses", 0},
		{"tty", 0},
	}
	for _, tt := range tests {
		t.Run(tt.flavor, func(t *testing.T) {
			app, out := newSessionApp(t, fakePinentryGPG(t, tt.flavor))

			result, err := app.runGPG(t.Context(), gpg.VersionCommand())

			if err != nil || result.ExitCode != 0 {
				t.Fatalf("runGPG = exit %d, %v", result.ExitCode, err)
			}
			if got := strings.Count(out.String(), notice); got != tt.want {
				t.Errorf("notice shown %d times in %q, want %d", got, out.String(), tt.want)
			}
		})
	}
}

// fakePinentryGPG is a gpg that reports launching a pinentry of the given
// flavor, as gpg does on its status fd (3).
func fakePinentryGPG(t *testing.T, flavor string) *gpg.Runner {
	t.Helper()
	script := "#!/bin/sh\necho '[GNUPG:] PINENTRY_LAUNCHED 4242 " + flavor + " 1.3.1 /dev/pts/3 -' >&3\n"
	bin := filepath.Join(t.TempDir(), "gpg")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runner, err := gpg.NewRunner(bin, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

// In a session, text shown on screen (plaintext, a public key) is never
// kept in the session's history, so no later redraw brings it back.
func TestShowOnScreenInSessionIsNotKept(t *testing.T) {
	tests := map[string]struct {
		accessible bool
		input      io.Reader
	}{
		"alternate screen": {input: strings.NewReader("\n")},
		"accessible mode":  {accessible: true, input: strings.NewReader("\n")},
		"no input":         {},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pty := ptytest.Open(t)
			pty.SetSize(80, 24)
			var out bytes.Buffer
			scr := screen.New(&out, pty.TTY, nil)
			scr.Enter()
			defer scr.Leave()
			app := New(Startup{Config: config.Default()}, scr)
			app.SetScreen(scr)
			app.SetInput(tc.input)
			if tc.accessible {
				scr.Leave()
			}
			fmt.Fprint(app.out, "before\n")

			if err := app.showOnScreen("secret line\n", "Decrypted:"); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if tc.accessible {
				scr.Enter() // accessible mode turned off
			} else {
				scr.Reenter() // after a curses pinentry
			}

			got := out.String()
			if strings.Contains(got, "secret line") {
				t.Errorf("shown text redrawn: %q", got)
			}
			if !strings.Contains(got, "before") {
				t.Errorf("session output not redrawn: %q", got)
			}
		})
	}
}

// Once the session's output after the banner outgrows the window, the
// compact header stays at the top: the wordmark and the info lines, then
// row 7 for gpg.conf warnings, one as printed or a summary of several, all
// of which stay in full at the start of the session.
func TestPrintBannerPinsHeader(t *testing.T) {
	warning := gpg.ConfigWarning{File: "/home/u/.gnupg/gpg.conf", Option: "allow-weak-digest-algos", Risk: "accepts SHA-1 signatures"}
	tests := map[string]struct {
		startup Startup
		row7    string
	}{
		"no warnings": {Startup{}, ""},
		"one warning": {
			Startup{ConfigWarnings: []gpg.ConfigWarning{warning}},
			`warning: /home/u/.gnupg/gpg.conf sets "allow-weak-digest-algos": accepts SHA-1 signatures`,
		},
		"gpg.conf not checked": {
			Startup{ConfigCheckErr: errors.New("permission denied")},
			"warning: could not check gpg.conf: permission denied",
		},
		"several warnings": {
			Startup{ConfigWarnings: []gpg.ConfigWarning{warning, warning, warning}},
			"warning: gpg.conf: 3 warnings, in full at the start of the session",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pty := ptytest.Open(t)
			pty.SetSize(120, 20)
			var out bytes.Buffer
			scr := screen.New(&out, pty.TTY, nil)
			scr.Enter()
			defer scr.Leave()
			startup := tc.startup
			startup.AppVersion = "dev"
			startup.GPG = gpg.Info{Bin: "/usr/bin/gpg", Version: gpg.Version{Major: 2, Minor: 4, Patch: 7}}
			startup.ConfigPath = "/home/u/.config/cryptosis/config.json"
			app := New(startup, scr)
			app.SetScreen(scr)

			app.printBanner()
			fmt.Fprint(scr, strings.Repeat("output\n", 20))
			out.Reset()
			scr.Reenter()

			rest, ok := strings.CutPrefix(out.String(), enterAlt+"\x1b[8;20r")
			if !ok {
				t.Fatalf("header not pinned: %q", out.String())
			}
			got := strings.Split(rest, "\r\n")[:7]
			want := []string{
				"░█▀▀░█▀▄░█░█░█▀█░▀█▀░█▀█░█▀▀░▀█▀░█▀▀",
				"░█░░░█▀▄░░█░░█▀▀░░█░░█░█░▀▀█░░█░░▀▀█",
				"░▀▀▀░▀░▀░░▀░░▀░░░░▀░░▀▀▀░▀▀▀░▀▀▀░▀▀▀",
				"cryptosis dev",
				"gpg:    /usr/bin/gpg (2.4.7)",
				"config: /home/u/.config/cryptosis/config.json",
				tc.row7,
			}
			if !slices.Equal(got, want) {
				t.Errorf("pinned header = %q, want %q", got, want)
			}
		})
	}
}

// While pinned, the banner isn't drawn below the header, which stands for
// it, so the header is pinned once the output after the banner no longer
// fits below it: 13 rows of a 20-row window, the cursor's row included.
// Several gpg.conf warnings count as output after it, so they stay in full
// at the start of the session, as row 7 says; one is in row 7 itself.
func TestPinnedHeaderHidesBanner(t *testing.T) {
	warning := gpg.ConfigWarning{File: "/home/u/.gnupg/gpg.conf", Option: "allow-weak-digest-algos", Risk: "accepts SHA-1 signatures"}
	tests := map[string]struct {
		warnings []gpg.ConfigWarning
		output   int // lines after the banner
		pinned   bool
	}{
		"no warnings, fits":          {nil, 12, false},
		"no warnings, outgrows":      {nil, 13, true},
		"one warning, fits":          {[]gpg.ConfigWarning{warning}, 12, false},
		"one warning, outgrows":      {[]gpg.ConfigWarning{warning}, 13, true},
		"several warnings, fits":     {[]gpg.ConfigWarning{warning, warning, warning}, 8, false}, // and the warnings, a blank line
		"several warnings, outgrows": {[]gpg.ConfigWarning{warning, warning, warning}, 9, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pty := ptytest.Open(t)
			pty.SetSize(120, 20)
			var out bytes.Buffer
			scr := screen.New(&out, pty.TTY, nil)
			scr.Enter()
			defer scr.Leave()
			app := New(Startup{AppVersion: "dev", ConfigWarnings: tc.warnings}, scr)
			app.SetScreen(scr)

			app.printBanner()
			fmt.Fprint(scr, strings.Repeat("output\n", tc.output))
			out.Reset()
			scr.Reenter()

			if got := strings.HasPrefix(out.String(), enterAlt+"\x1b[8;20r"); got != tc.pinned {
				t.Errorf("pinned = %v, want %v: %q", got, tc.pinned, out.String())
			}
		})
	}
}
