// Package terminal keeps what is typed into the user's terminal from being
// shown or read when no prompt is asking for it, and reports its size.
package terminal

import (
	"os"

	"golang.org/x/sys/unix"
)

// Quiet turns echo off on f, a terminal, leaving line mode and signals as they
// are. restore discards input typed but not yet read, then puts back the mode
// f had. Not a terminal: both do nothing.
//
// Calls nest: an inner restore puts back the outer Quiet's mode.
func Quiet(f *os.File) (restore func()) {
	saved, err := getMode(f)
	if err != nil {
		return func() {}
	}
	quiet := *saved
	quiet.Lflag &^= unix.ECHO | unix.ECHONL
	if setMode(f, &quiet) != nil {
		return func() {}
	}
	return func() {
		// Best effort: the terminal may be gone (hung up), and there is
		// nothing better to do with it than leave it.
		_ = control(f, discardInput)
		_ = setMode(f, saved)
	}
}

func getMode(f *os.File) (*unix.Termios, error) {
	var mode *unix.Termios
	err := control(f, func(fd int) (err error) {
		mode, err = unix.IoctlGetTermios(fd, getTermios)
		return err
	})
	return mode, err
}

func setMode(f *os.File, mode *unix.Termios) error {
	return control(f, func(fd int) error { return unix.IoctlSetTermios(fd, setTermios, mode) })
}

// control runs op on f's descriptor without f.Fd, which would switch a
// non-blocking f (stdin read by a TUI) to blocking mode.
func control(f *os.File, op func(fd int) error) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := conn.Control(func(fd uintptr) { opErr = op(int(fd)) }); err != nil {
		return err
	}
	return opErr
}
