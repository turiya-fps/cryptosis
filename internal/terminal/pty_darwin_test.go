package terminal_test

import (
	"bytes"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const getTermios = unix.TIOCGETA

// openPTY returns a new pseudo-terminal: ptm is the side a terminal emulator
// holds (typing goes in, what is shown comes out), tty the side a program uses.
func openPTY(t *testing.T) (ptm, tty *os.File) {
	t.Helper()
	ptmFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	ptm = os.NewFile(uintptr(ptmFD), "/dev/ptmx")
	t.Cleanup(func() { _ = ptm.Close() }) // the test is over; nothing to report
	if err := unix.IoctlSetInt(ptmFD, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatalf("grant pty: %v", err)
	}
	if err := unix.IoctlSetInt(ptmFD, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	// TIOCPTYGNAME fills a 128-byte buffer (sys/ttycom.h), and x/sys has no
	// libSystem wrapper for an ioctl that writes a buffer.
	var name [128]byte
	//nolint:staticcheck // SA1019: no libSystem wrapper for this ioctl; test-only.
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(ptmFD), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		t.Fatalf("pty name: %v", errno)
	}
	n := bytes.IndexByte(name[:], 0)
	if n < 0 {
		n = len(name)
	}
	return ptm, openTTY(t, string(name[:n]))
}
