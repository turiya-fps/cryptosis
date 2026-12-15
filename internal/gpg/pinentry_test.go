package gpg_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

func TestCursesPinentry(t *testing.T) {
	launched := func(args ...string) gpg.StatusLine {
		return gpg.StatusLine{Keyword: "PINENTRY_LAUNCHED", Args: args}
	}
	tests := []struct {
		name     string
		statuses gpg.Statuses
		want     bool
	}{
		{"no status", nil, false},
		{"no pinentry", gpg.Statuses{{Keyword: "DECRYPTION_OKAY"}}, false},
		{"curses", gpg.Statuses{launched("4242", "curses", "1.3.1", "/dev/pts/3", "-")}, true},
		{"gnome3 fallen back to curses", gpg.Statuses{launched("4242", "gnome3:curses", "1.3.1", "/dev/pts/3", "-")}, true},
		{"qt fallen back to curses", gpg.Statuses{launched("4242", "qt5:curses", "1.3.1", "/dev/pts/3", "-")}, true},
		{"bare pinentry, flavor unknown", gpg.Statuses{launched("4242", "pinentry", "1.3.1", "/dev/pts/3", "-")}, true},
		{"unknown wrapper", gpg.Statuses{launched("4242", "my-wrapper", "1.0", "/dev/pts/3", "-")}, true},
		{"flavor missing", gpg.Statuses{launched("4242")}, true},
		{"gnome3", gpg.Statuses{launched("4242", "gnome3", "1.3.1", "/dev/pts/3", ":0")}, false},
		{"qt5 with pid extra", gpg.Statuses{launched("4242:7", "qt5", "1.3.1", "/dev/pts/3", ":0")}, false},
		{"gtk2", gpg.Statuses{launched("4242", "gtk2", "1.3.1", "/dev/pts/3", ":0")}, false},
		{"mac", gpg.Statuses{launched("4242", "mac", "1.1.1", "?", "?")}, false},
		{"tty, no screen switch", gpg.Statuses{launched("4242", "tty", "1.3.1", "/dev/pts/3", "-")}, false},
		{"curses after gnome3", gpg.Statuses{
			launched("4242", "gnome3", "1.3.1", "/dev/pts/3", ":0"),
			launched("4343", "curses", "1.3.1", "/dev/pts/3", "-"),
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.statuses.CursesPinentry(); got != tt.want {
				t.Errorf("CursesPinentry() = %v, want %v", got, tt.want)
			}
		})
	}
}

func FuzzCursesPinentry(f *testing.F) {
	f.Add([]byte("[GNUPG:] PINENTRY_LAUNCHED 4242 curses 1.3.1 /dev/pts/3 -\n"))
	f.Add([]byte("[GNUPG:] PINENTRY_LAUNCHED 4242:1 gnome3:curses\n[GNUPG:] DECRYPTION_OKAY\n"))
	f.Add([]byte("[GNUPG:] PINENTRY_LAUNCHED\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		statuses := gpg.Statuses(gpg.ParseStatus(data))
		if statuses.CursesPinentry() && !statuses.Has("PINENTRY_LAUNCHED") {
			t.Fatalf("curses pinentry reported without PINENTRY_LAUNCHED in %q", data)
		}
	})
}

// The notice says where to type when the pinentry is a window, which may open
// without focus. A terminal pinentry must not get it: printing would corrupt
// what it draws.
func TestPinentryNotice(t *testing.T) {
	launched := func(pidAndFlavor string) string {
		return "[GNUPG:] PINENTRY_LAUNCHED " + pidAndFlavor + " 1.3.1 /dev/pts/3 :0"
	}
	tests := []struct {
		name   string
		status []string
		want   int
	}{
		{"no pinentry", []string{"[GNUPG:] DECRYPTION_OKAY"}, 0},
		{"qt", []string{launched("4242 qt")}, 1},
		{"qt5 with pid extra", []string{launched("4242:7 qt5")}, 1},
		{"qt6", []string{launched("4242 qt6")}, 1},
		{"gnome3", []string{launched("4242 gnome3")}, 1},
		{"gtk2", []string{launched("4242 gtk2")}, 1},
		{"fltk", []string{launched("4242 fltk")}, 1},
		{"mac", []string{launched("4242 mac")}, 1},
		{"curses", []string{launched("4242 curses")}, 0},
		{"qt5 fallen back to curses", []string{launched("4242 qt5:curses")}, 0},
		{"tty", []string{launched("4242 tty")}, 0},
		{"emacs", []string{launched("4242 emacs")}, 0},
		{"bare pinentry, flavor unknown", []string{launched("4242 pinentry")}, 0},
		{"flavor missing", []string{"[GNUPG:] PINENTRY_LAUNCHED 4242"}, 0},
		{"two windows, one notice", []string{launched("4242 qt"), launched("4343 qt")}, 1},
		{"window after curses", []string{launched("4242 curses"), launched("4343 gnome3")}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := statusGPG(t, tt.status...)
			calls := 0

			result, err := runner.Run(t.Context(), gpg.VersionCommand().WithPinentryNotice(func() { calls++ }))

			if err != nil || result.ExitCode != 0 {
				t.Fatalf("Run = exit %d, %v", result.ExitCode, err)
			}
			if calls != tt.want {
				t.Errorf("notice shown %d times, want %d", calls, tt.want)
			}
		})
	}
}

// statusGPG is a gpg that writes lines to its status fd (3), as gpg does
// while it runs.
func statusGPG(t *testing.T, lines ...string) *gpg.Runner {
	t.Helper()
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.Join(lines, "' '") + "' >&3\n"
	bin := filepath.Join(t.TempDir(), "gpg")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	runner, err := gpg.NewRunner(bin, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return runner
}
