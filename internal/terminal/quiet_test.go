package terminal_test

import (
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/terminal"
)

func TestQuietHidesAndDiscardsTypedInput(t *testing.T) {
	pty := ptytest.Open(t)
	original := pty.Mode()

	restore := terminal.Quiet(pty.TTY)
	pty.Type("secret")
	shown := pty.Shown()
	restore()

	if strings.Contains(shown, "secret") {
		t.Errorf("terminal showed %q; want typed input hidden", shown)
	}
	if pty.Pending() {
		t.Error("typed input still waiting to be read after restore; want it discarded")
	}
	if got := pty.Mode(); got != original {
		t.Errorf("mode after restore = %+v, want %+v", got, original)
	}
}

func TestQuietKeepsLineModeAndSignals(t *testing.T) {
	pty := ptytest.Open(t)
	const kept = unix.ICANON | unix.ISIG
	want := pty.Mode().Lflag & kept

	restore := terminal.Quiet(pty.TTY)
	defer restore()

	if got := pty.Mode().Lflag & kept; got != want {
		t.Errorf("ICANON|ISIG under Quiet = %#x, want %#x", got, want)
	}
}

func TestQuietNested(t *testing.T) {
	pty := ptytest.Open(t)
	original := pty.Mode()

	restoreOuter := terminal.Quiet(pty.TTY)
	restoreInner := terminal.Quiet(pty.TTY)
	restoreInner()
	if pty.Mode().Lflag&unix.ECHO != 0 {
		t.Error("echo on after the inner restore; want the outer quiet mode back")
	}
	restoreOuter()
	if got := pty.Mode(); got != original {
		t.Errorf("mode after the outer restore = %+v, want %+v", got, original)
	}
}

func TestQuietNotATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.WriteString(w, "data"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	terminal.Quiet(r)()

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "data" {
		t.Errorf("pipe holds %q after Quiet, want %q left alone", got, "data")
	}
}
