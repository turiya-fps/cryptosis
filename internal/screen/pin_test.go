package screen_test

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

// header is a compact header of 7 rows, as the session pins.
var header = []string{"h1", "h2", "h3", "h4", "h5", "h6", "h7"}

// lines returns session output of the numbered lines from to to.
func lines(from, to int) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "%d\n", i)
	}
	return b.String()
}

// shown is lines as redrawn: rows joined by CR LF, ending on the empty
// open line, where the cursor is.
func shown(from, to int) string {
	return strings.ReplaceAll(lines(from, to), "\n", "\r\n")
}

// pinned is the header drawn in rows 1–7, then the scroll region set to
// rows 8–h, with the cursor at its top.
func pinned(h int, header []string) string {
	return fmt.Sprintf("\x1b[8;%dr", h) + strings.Join(header, "\r\n") + "\r\n"
}

// The header is pinned only once the session's output no longer fits the
// window: until then the screen looks as it always has, full art first.
func TestPinnedHeader(t *testing.T) {
	tests := map[string]struct {
		w, h   int
		header []string // nil: never pinned
		output string
		want   string // redrawn after the enter sequence
	}{
		"fits": {20, 20, header, lines(1, 19), shown(1, 19)},
		// 21 rows with the open line: the header, then the last 13 rows in
		// the scroll region below it.
		"outgrows": {20, 20, header, lines(1, 20), pinned(20, header) + shown(9, 20)},
		// Too short for the header and a form: the whole window scrolls.
		"under 20 rows": {20, 19, header, lines(1, 20), shown(3, 20)},
		// Row 7 stays blank, between the header and the history.
		"short header": {20, 20, header[:6], lines(1, 20), pinned(20, []string{"h1", "h2", "h3", "h4", "h5", "h6", ""}) + shown(9, 20)},
		"long header":  {20, 20, append(slices.Clone(header), "h8"), lines(1, 20), pinned(20, header) + shown(9, 20)},
		// A wrapped row would push the region down.
		"wide header row": {
			20, 20, slices.Concat(header[:6], []string{strings.Repeat("x", 25)}), lines(1, 20),
			pinned(20, slices.Concat(header[:6], []string{strings.Repeat("x", 20)})) + shown(9, 20),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s, _, out := newSizedScreen(t, tc.w, tc.h)
			if tc.header != nil {
				s.Pin(tc.header)
			}
			fmt.Fprint(s, tc.output)
			out.Reset()

			s.Reenter()

			if got, want := out.String(), enter+tc.want; got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
		})
	}
}

// The output before Pin, such as the full banner, is what the header stands
// for: never drawn below it. So the header is pinned only once the output
// after Pin no longer fits below it, and takes over from the banner without
// both showing; until then the whole window scrolls, as it always has.
func TestPinnedHeaderHidesOutputBeforePin(t *testing.T) {
	tests := map[string]struct {
		after string // output after Pin; lines 1–10 come before it
		want  string // redrawn after the enter sequence
	}{
		// 13 rows with the open line: as many as fit below the header.
		"after Pin fits below the header": {lines(11, 22), shown(4, 22)},
		"after Pin outgrows the area":     {lines(11, 23), pinned(20, header) + shown(12, 23)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s, _, out := newSizedScreen(t, 20, 20)
			fmt.Fprint(s, lines(1, 10))
			s.Pin(header)
			fmt.Fprint(s, tc.after)
			out.Reset()

			s.Reenter()

			if got, want := out.String(), enter+tc.want; got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
		})
	}
}

// resetRegion lets the whole window scroll again, and mouseOff turns off
// every mouse mode bubbletea turns on.
const (
	resetRegion = "\x1b[r"
	mouseOff    = "\x1b[?1002l\x1b[?1003l\x1b[?1006l"
)

// A scroll region outlives the alternate screen in xterm-like terminals, so
// leaving after pinning lets the whole window scroll again first. It also
// turns mouse reporting off, in case the session left it on.
func TestLeaveAfterPinning(t *testing.T) {
	tests := map[string]struct {
		output string
		want   string
	}{
		"pinned":       {lines(1, 20), resetRegion + mouseOff + leave},
		"never pinned": {lines(1, 19), leave},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			s, _, out := newSizedScreen(t, 20, 20)
			s.Pin(header)
			fmt.Fprint(s, tc.output)
			s.Reenter()
			out.Reset()

			s.Leave()

			if got := out.String(); got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

// The layout follows the window: a redraw after a resize pins the header,
// or lets the whole window scroll again, as the new size requires.
func TestPinnedHeaderFollowsResize(t *testing.T) {
	s, pty, out := newSizedScreen(t, 20, 20)
	s.Pin(header)
	fmt.Fprint(s, lines(1, 20))
	steps := []struct {
		w, h int
		want string // redrawn after the enter sequence
	}{
		{20, 20, pinned(20, header) + shown(9, 20)},
		{20, 19, resetRegion + shown(3, 20)},
		{20, 20, pinned(20, header) + shown(9, 20)},
		{20, 30, resetRegion + shown(1, 20)},
		{20, 30, shown(1, 20)},
	}
	for i, step := range steps {
		pty.SetSize(step.w, step.h)
		out.Reset()

		s.Reenter()

		if got, want := out.String(), enter+step.want; got != want {
			t.Errorf("step %d (%d×%d): output = %q, want %q", i, step.w, step.h, got, want)
		}
	}
}

// While pinned, private output is shown below the header, in the scroll
// region, so long text scrolls there; only the region is cleared before it.
func TestPrivateWhilePinned(t *testing.T) {
	s, _, out := newSizedScreen(t, 20, 20)
	s.Pin(header)
	fmt.Fprint(s, lines(1, 20))
	s.Reenter()
	out.Reset()

	err := s.Private(func(w io.Writer) error {
		_, err := fmt.Fprint(w, "secret\n")
		return err
	})

	if err != nil {
		t.Fatal(err)
	}
	const clearRegion = "\x1b[8;1H\x1b[J"
	if got, want := out.String(), clearRegion+"secret\n"+clearSeq+pinned(20, header)+shown(9, 20); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}
