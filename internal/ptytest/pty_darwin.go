package ptytest

import (
	"bytes"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const getTermios = unix.TIOCGETA

// openPTM opens the user's side of a new pty, closed when the test ends, and
// names the program's side.
func openPTM(t testing.TB) (ptm *os.File, ttyName string) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	ptm = os.NewFile(uintptr(fd), "/dev/ptmx")
	t.Cleanup(func() { _ = ptm.Close() }) // the test is over; nothing to report
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatalf("grant pty: %v", err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	// TIOCPTYGNAME fills a 128-byte buffer (sys/ttycom.h), and x/sys has no
	// libSystem wrapper for an ioctl that writes a buffer.
	var name [128]byte
	//nolint:staticcheck,gosec // SA1019, G103: no libSystem wrapper for this ioctl; tests only.
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		t.Fatalf("pty name: %v", errno)
	}
	n := bytes.IndexByte(name[:], 0)
	if n < 0 {
		n = len(name)
	}
	return ptm, string(name[:n])
}
