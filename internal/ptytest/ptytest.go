// Package ptytest provides a real pseudo-terminal for tests of code that
// changes how the user's terminal treats typing.
package ptytest

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// waitFor bounds every wait on the pty, so a broken test fails instead of hanging.
const waitFor = 5 * time.Second

// marker ends what Shown reads; tests never type it.
const marker = "\x00END-OF-SHOWN\x00"

// PTY is a pseudo-terminal: TTY is the side a program uses as its terminal,
// and the user's side types into it and reads what it shows.
type PTY struct {
	TTY *os.File
	t   testing.TB
	ptm *os.File
}

// Open returns a new pty, closed when the test ends. Its TTY is not the
// test's controlling terminal.
func Open(t testing.TB) *PTY {
	t.Helper()
	ptm, ttyName := openPTM(t)
	fd, err := unix.Open(ttyName, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", ttyName, err)
	}
	tty := os.NewFile(uintptr(fd), ttyName)
	t.Cleanup(func() { _ = tty.Close() }) // the test is over; nothing to report
	return &PTY{TTY: tty, t: t, ptm: ptm}
}

// Type types line and Enter, and waits until the terminal has it ready to
// read, so it has also been echoed if echo is on. Safe to call from any
// goroutine: it reports failure with t.Error and returns false.
func (p *PTY) Type(line string) bool {
	p.t.Helper()
	if _, err := io.WriteString(p.ptm, line+"\n"); err != nil {
		p.t.Errorf("type: %v", err)
		return false
	}
	ready, err := readable(p.TTY, waitFor)
	if err != nil || !ready {
		p.t.Errorf("typed line never reached the terminal (poll: %v)", err)
		return false
	}
	return true
}

// Shown returns what the terminal has shown since the last call, the echo of
// typing included.
func (p *PTY) Shown() string {
	p.t.Helper()
	if _, err := io.WriteString(p.TTY, marker); err != nil {
		p.t.Fatalf("write marker: %v", err)
	}
	var shown bytes.Buffer
	buf := make([]byte, 256)
	for !bytes.HasSuffix(shown.Bytes(), []byte(marker)) {
		ready, err := readable(p.ptm, waitFor)
		if err != nil || !ready {
			p.t.Fatalf("marker never shown (poll: %v); got %q", err, shown.String())
		}
		n, err := p.ptm.Read(buf)
		if err != nil {
			p.t.Fatalf("read what the terminal showed: %v", err)
		}
		shown.Write(buf[:n])
	}
	return string(bytes.TrimSuffix(shown.Bytes(), []byte(marker)))
}

// Pending reports whether typed input is waiting for a program to read it.
func (p *PTY) Pending() bool {
	p.t.Helper()
	ready, err := readable(p.TTY, 0)
	if err != nil {
		p.t.Fatalf("poll: %v", err)
	}
	return ready
}

// Mode returns the terminal's current mode.
func (p *PTY) Mode() unix.Termios {
	p.t.Helper()
	mode, err := unix.IoctlGetTermios(int(p.TTY.Fd()), getTermios)
	if err != nil {
		p.t.Fatalf("read terminal mode: %v", err)
	}
	return *mode
}

// SetSize sets the terminal's window size, w columns by h rows. A new pty
// has none (0×0).
func (p *PTY) SetSize(w, h int) {
	p.t.Helper()
	size := unix.Winsize{Col: uint16(w), Row: uint16(h)} //nolint:gosec // G115: test sizes are small
	if err := unix.IoctlSetWinsize(int(p.TTY.Fd()), unix.TIOCSWINSZ, &size); err != nil {
		p.t.Fatalf("set window size: %v", err)
	}
}

// readable reports whether f has input to read within timeout.
func readable(f *os.File, timeout time.Duration) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}} //nolint:gosec // G115: descriptors are small non-negative ints; poll(2) takes an int
	for {
		n, err := unix.Poll(fds, int(timeout.Milliseconds()))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		return n > 0 && fds[0].Revents&unix.POLLIN != 0, nil
	}
}
