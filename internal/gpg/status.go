package gpg

import (
	"bufio"
	"bytes"
	"strings"
)

const statusPrefix = "[GNUPG:] "

// StatusLine is one machine-readable line from gpg's --status-fd stream.
// See gnupg doc/DETAILS. Args are raw and must be sanitized before display.
type StatusLine struct {
	Keyword string
	Args    []string
}

// ParseStatusLine parses a single status line without its trailing newline.
func ParseStatusLine(line string) (StatusLine, bool) {
	rest, found := strings.CutPrefix(line, statusPrefix)
	if !found {
		return StatusLine{}, false
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return StatusLine{}, false
	}
	return StatusLine{Keyword: fields[0], Args: fields[1:]}, true
}

// ParseStatus parses a whole status stream, skipping lines that are not status lines.
func ParseStatus(data []byte) []StatusLine {
	var lines []StatusLine
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 4096), maxStatusLineBytes)
	for scanner.Scan() {
		if line, ok := ParseStatusLine(scanner.Text()); ok {
			lines = append(lines, line)
		}
	}
	return lines
}

// Statuses is the ordered status output of one gpg invocation.
type Statuses []StatusLine

// Has reports whether any line has the given keyword.
func (s Statuses) Has(keyword string) bool {
	_, found := s.First(keyword)
	return found
}

// First returns the first line with the given keyword.
func (s Statuses) First(keyword string) (StatusLine, bool) {
	for _, line := range s {
		if line.Keyword == keyword {
			return line, true
		}
	}
	return StatusLine{}, false
}

// ErrMissingEnvvar is gpg's GPG_ERR_MISSING_ENVVAR (source 5, code 83), seen
// when pinentry-curses cannot start because TERM has no terminfo entry.
const ErrMissingEnvvar = "83886383"

// HasErrorCode reports whether an ERROR or FAILURE line carries the given
// gpg error code (their last argument, per doc/DETAILS).
func (s Statuses) HasErrorCode(code string) bool {
	for _, line := range s {
		isErrorLine := line.Keyword == "ERROR" || line.Keyword == "FAILURE"
		if isErrorLine && len(line.Args) > 0 && line.Args[len(line.Args)-1] == code {
			return true
		}
	}
	return false
}

// windowPinentry reports whether a pinentry flavor (GETINFO flavor, gnupg
// doc/DETAILS PINENTRY_LAUNCHED) opens a window of its own.
func windowPinentry(flavor string) bool {
	switch flavor {
	case "gtk2", "gtk", "gnome3", "qt", "qt4", "qt5", "qt6", "tqt", "fltk", "efl", "w32", "mac":
		return true
	}
	return false
}

// screenlessPinentry reports whether a pinentry flavor is known not to switch
// the terminal's screen: window pinentries, pinentry-emacs, and pinentry-tty,
// which prompts inline.
func screenlessPinentry(flavor string) bool {
	return windowPinentry(flavor) || flavor == "emacs" || flavor == "tty"
}

// pinentryNotice calls notice the first time gpg reports launching a pinentry
// that opens a window. Only the status reader goroutine uses it.
type pinentryNotice struct {
	notice func()
	shown  bool
}

func (n *pinentryNotice) observe(line StatusLine) {
	if n.shown || line.Keyword != "PINENTRY_LAUNCHED" || len(line.Args) < 2 || !windowPinentry(line.Args[1]) {
		return
	}
	n.shown = true
	n.notice()
}

// CursesPinentry reports whether gpg launched a pinentry that may be
// curses: curses itself, a GUI one fallen back to curses (flavor
// "<name>:curses"), or one whose flavor is unknown, such as a pinentry run
// by the bare name "pinentry". Closing a curses pinentry switches the
// terminal back to its normal screen (endwin), so unknown counts as curses.
func (s Statuses) CursesPinentry() bool {
	for _, line := range s {
		if line.Keyword != "PINENTRY_LAUNCHED" {
			continue
		}
		if len(line.Args) < 2 || !screenlessPinentry(line.Args[1]) {
			return true
		}
	}
	return false
}
