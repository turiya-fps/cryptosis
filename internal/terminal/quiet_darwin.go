package terminal

import "golang.org/x/sys/unix"

const (
	getTermios = unix.TIOCGETA
	setTermios = unix.TIOCSETA
)

// fread names the input queue for TIOCFLUSH (FREAD in sys/fcntl.h); x/sys
// doesn't define it for darwin.
const fread = 0x1

// discardInput is tcflush(fd, TCIFLUSH); TIOCFLUSH takes the queue by pointer.
func discardInput(fd int) error {
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, fread)
}
