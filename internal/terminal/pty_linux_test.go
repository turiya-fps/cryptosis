package terminal_test

import (
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

const getTermios = unix.TCGETS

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
	if err := unix.IoctlSetPointerInt(ptmFD, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	n, err := unix.IoctlGetUint32(ptmFD, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("pty number: %v", err)
	}
	return ptm, openTTY(t, "/dev/pts/"+strconv.FormatUint(uint64(n), 10))
}
