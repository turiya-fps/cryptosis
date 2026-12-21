package terminal

import (
	"os"

	"golang.org/x/sys/unix"
)

// Size returns f's window size, w columns by h rows. ok is false when f is
// not a terminal or the terminal doesn't know its size (0×0).
func Size(f *os.File) (w, h int, ok bool) {
	var size *unix.Winsize
	err := control(f, func(fd int) (err error) {
		size, err = unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		return err
	})
	if err != nil || size.Col == 0 || size.Row == 0 {
		return 0, 0, false
	}
	return int(size.Col), int(size.Row), true
}
