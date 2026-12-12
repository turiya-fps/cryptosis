package gpg_test

import (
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
