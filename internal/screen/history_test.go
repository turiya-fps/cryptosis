package screen_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// newSizedScreen returns a Screen on the alternate screen of a w×h
// terminal, the pty, whose output is the returned buffer.
func newSizedScreen(t *testing.T, w, h int) (*screen.Screen, *ptytest.PTY, *bytes.Buffer) {
	t.Helper()
	pty := ptytest.Open(t)
	pty.SetSize(w, h)
	var out bytes.Buffer
	s := screen.New(&out, pty.TTY, nil)
	s.Enter()
	t.Cleanup(s.Leave)
	return s, pty, &out
}

// After something cleared the screen behind the session's back, such as a
// curses pinentry, the session's output is drawn again: as much as fits,
// wrapped as the terminal wraps it, ending where the cursor was.
func TestReenterRedrawsHistory(t *testing.T) {
	tests := map[string]struct {
		w, h   int
		output string
		want   string // after the enter sequence
	}{
		"nothing yet":            {10, 4, "", ""},
		"fits":                   {10, 4, "one\ntwo\n", "one\r\ntwo\r\n"},
		"taller than the window": {10, 4, "1\n2\n3\n4\n5\n", "3\r\n4\r\n5\r\n"},
		"wrapped":                {5, 4, "abcdefgh\nij\n", "abcde\r\nfgh\r\nij\r\n"},
		"wrapped, taller":        {5, 3, "abcdefgh\nij\n", "fgh\r\nij\r\n"},
		"blank lines":            {10, 4, "one\n\ntwo\n", "one\r\n\r\ntwo\r\n"},
		"mid-line":               {10, 4, "one\ntw", "one\r\ntw"},
		"across writes":          {10, 4, "o|ne\nt|wo|\n", "one\r\ntwo\r\n"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s, _, out := newSizedScreen(t, tc.w, tc.h)
			for _, part := range bytes.Split([]byte(tc.output), []byte("|")) {
				fmt.Fprintf(s, "%s", part)
			}
			out.Reset()

			s.Reenter()

			if got, want := out.String(), enter+tc.want; got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
		})
	}
}

// After a resize the history is wrapped at the new width, output written
// since the last redraw included.
func TestReenterAfterResize(t *testing.T) {
	s, pty, out := newSizedScreen(t, 10, 6)
	steps := []struct {
		w, h   int // window size before writing
		output string
		want   string // redrawn after the enter sequence
	}{
		{10, 6, "abcdefgh\n", "abcdefgh\r\n"},
		{5, 6, "ijklmn\n", "abcde\r\nfgh\r\nijklm\r\nn\r\n"},
		{5, 6, "opqrstu\n", "fgh\r\nijklm\r\nn\r\nopqrs\r\ntu\r\n"},
		{8, 6, "", "abcdefgh\r\nijklmn\r\nopqrstu\r\n"},
	}
	for i, step := range steps {
		pty.SetSize(step.w, step.h)
		fmt.Fprint(s, step.output)
		out.Reset()

		s.Reenter()

		if got, want := out.String(), enter+step.want; got != want {
			t.Errorf("step %d (%d×%d): output = %q, want %q", i, step.w, step.h, got, want)
		}
	}
}

// Tabs are written as spaces to the next multiple of 8 columns, so the
// history wraps as the terminal does: a terminal's tab moves the cursor
// without writing cells, and its stops depend on the row it is on.
func TestWriteExpandsTabs(t *testing.T) {
	tests := map[string]struct {
		writes []string
		want   string
	}{
		"start of line":   {[]string{"\tx\n"}, "        x\n"},
		"mid-line":        {[]string{"abc\tx\n"}, "abc     x\n"},
		"at a stop":       {[]string{"abcdefgh\tx\n"}, "abcdefgh        x\n"},
		"two":             {[]string{"a\tb\tc\n"}, "a       b       c\n"},
		"across writes":   {[]string{"abc", "\tx\n"}, "abc" + "     x\n"},
		"after a newline": {[]string{"abcdefghij\n\tx\n"}, "abcdefghij\n        x\n"},
		"wide characters": {[]string{"漢\tx\n"}, "漢      x\n"},
		"no tabs":         {[]string{"plain\n"}, "plain\n"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s, _, out := newSizedScreen(t, 80, 24)
			out.Reset()

			for _, text := range tc.writes {
				if n, err := fmt.Fprint(s, text); n != len(text) || err != nil {
					t.Errorf("Fprint(%q) = %d, %v; want %d, nil", text, n, err, len(text))
				}
			}

			if got := out.String(); got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRedrawnTabsWrapAsShown(t *testing.T) {
	s, _, out := newSizedScreen(t, 10, 4)
	fmt.Fprint(s, "abcd\tefgh\n")
	out.Reset()

	s.Reenter()

	if got, want := out.String(), enter+"abcd    ef\r\ngh\r\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

const clearSeq = "\x1b[H\x1b[2J"

// Private output, such as decrypted text, is shown on a cleared screen and
// never kept: once fn returns the screen is cleared and the history drawn
// again, without it.
func TestPrivateIsNotKept(t *testing.T) {
	s, _, out := newSizedScreen(t, 10, 4)
	fmt.Fprint(s, "one\n")
	out.Reset()
	errFn := errors.New("fn failed")

	err := s.Private(func(w io.Writer) error {
		fmt.Fprint(w, "secret\n")
		return errFn
	})

	if !errors.Is(err, errFn) {
		t.Errorf("Private = %v, want fn's error %v", err, errFn)
	}
	if got, want := out.String(), clearSeq+"secret\n"+clearSeq+"one\r\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	out.Reset()
	s.Reenter()
	if got, want := out.String(), enter+"one\r\n"; got != want {
		t.Errorf("redrawn later = %q, want %q", got, want)
	}
}

// Turning accessible mode off enters the alternate screen again, with the
// session's output so far, that written on the normal screen included.
func TestEnterAgainRedrawsHistory(t *testing.T) {
	s, _, out := newSizedScreen(t, 10, 4)
	fmt.Fprint(s, "one\n")
	s.Leave()
	fmt.Fprint(s, "two\n")
	out.Reset()

	s.Enter()

	if got, want := out.String(), enter+"one\r\ntwo\r\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

// In accessible mode the session is on the normal screen. Private output
// is shown on the alternate screen, which is cleared when fn returns, and
// is not kept for when the session enters the alternate screen again.
func TestPrivateOnNormalScreen(t *testing.T) {
	s, _, out := newSizedScreen(t, 10, 4)
	s.Leave()
	fmt.Fprint(s, "one\n")
	out.Reset()

	err := s.Private(func(w io.Writer) error {
		_, err := fmt.Fprint(w, "secret\n")
		return err
	})

	if err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), enter+"secret\n"+leave; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if s.Active() {
		t.Error("Active() = true after Private; want the session still on the normal screen")
	}
	out.Reset()
	s.Enter()
	if got, want := out.String(), enter+"one\r\n"; got != want {
		t.Errorf("entered later = %q, want %q", got, want)
	}
}
