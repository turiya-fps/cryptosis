package terminal_test

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/turiya-fps/cryptosis/internal/terminal"
)

// waitFor bounds every wait on the pty, so a broken test fails instead of hanging.
const waitFor = 5 * time.Second

func TestQuietHidesAndDiscardsTypedInput(t *testing.T) {
	ptm, tty := openPTY(t)
	original := termios(t, tty)

	restore := terminal.Quiet(tty)
	typeLine(t, ptm, tty, "secret")
	shown := showMarker(t, ptm, tty)
	restore()

	if strings.Contains(shown, "secret") {
		t.Errorf("terminal showed %q; want typed input hidden", shown)
	}
	if readable(t, tty, 0) {
		t.Error("typed input still waiting to be read after restore; want it discarded")
	}
	if got := termios(t, tty); *got != *original {
		t.Errorf("mode after restore = %+v, want %+v", *got, *original)
	}
}

func TestQuietKeepsLineModeAndSignals(t *testing.T) {
	_, tty := openPTY(t)
	const kept = unix.ICANON | unix.ISIG
	want := termios(t, tty).Lflag & kept

	restore := terminal.Quiet(tty)
	defer restore()

	if got := termios(t, tty).Lflag & kept; got != want {
		t.Errorf("ICANON|ISIG under Quiet = %#x, want %#x", got, want)
	}
}

func TestQuietNested(t *testing.T) {
	_, tty := openPTY(t)
	original := termios(t, tty)

	restoreOuter := terminal.Quiet(tty)
	restoreInner := terminal.Quiet(tty)
	restoreInner()
	if termios(t, tty).Lflag&unix.ECHO != 0 {
		t.Error("echo on after the inner restore; want the outer quiet mode back")
	}
	restoreOuter()
	if got := termios(t, tty); *got != *original {
		t.Errorf("mode after the outer restore = %+v, want %+v", *got, *original)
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

// openTTY opens the program side of a pty by name.
func openTTY(t *testing.T, name string) *os.File {
	t.Helper()
	fd, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	tty := os.NewFile(uintptr(fd), name)
	t.Cleanup(func() { _ = tty.Close() }) // the test is over; nothing to report
	return tty
}

func termios(t *testing.T, f *os.File) *unix.Termios {
	t.Helper()
	got, err := unix.IoctlGetTermios(int(f.Fd()), getTermios)
	if err != nil {
		t.Fatalf("read terminal mode: %v", err)
	}
	return got
}

// typeLine types line and Enter, and waits until the terminal has it ready to read.
func typeLine(t *testing.T, ptm, tty *os.File, line string) {
	t.Helper()
	if _, err := io.WriteString(ptm, line+"\n"); err != nil {
		t.Fatalf("type: %v", err)
	}
	if !readable(t, tty, waitFor) {
		t.Fatalf("typed line never reached the terminal")
	}
}

// showMarker writes a marker to the terminal and returns everything it showed
// up to and including it: what it echoed of typing comes first.
func showMarker(t *testing.T, ptm, tty *os.File) string {
	t.Helper()
	const marker = "END-OF-TEST"
	if _, err := io.WriteString(tty, marker); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	var shown bytes.Buffer
	buf := make([]byte, 256)
	for !bytes.Contains(shown.Bytes(), []byte(marker)) {
		if !readable(t, ptm, waitFor) {
			t.Fatalf("marker never shown; got %q", shown.String())
		}
		n, err := ptm.Read(buf)
		if err != nil {
			t.Fatalf("read what the terminal showed: %v", err)
		}
		shown.Write(buf[:n])
	}
	return shown.String()
}

// readable reports whether f has input to read within timeout.
func readable(t *testing.T, f *os.File, timeout time.Duration) bool {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, int(timeout.Milliseconds()))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		return n > 0 && fds[0].Revents&unix.POLLIN != 0
	}
}
