package screen_test

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/cvt"
	"github.com/charmbracelet/x/ansi"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// formTerm is a session's terminal for a form test: an emulated w×h
// terminal that shows what the screen and the form write. Keys are typed
// separately, as the emulator's answers to queries, which nothing answers
// in a form test either, are kept for the test to read. Use it inside a
// synctest bubble.
type formTerm struct {
	t       *testing.T
	emu     *cvt.SafeEmulator
	pty     *ptytest.PTY
	s       *screen.Screen
	keys    scriptedKeys
	filter  func(tea.Model, tea.Msg) tea.Msg // passed to RunForm
	done    chan error
	answers chan string
}

// newFormTerm returns a session on the alternate screen of a w×h terminal.
func newFormTerm(t *testing.T, w, h int) *formTerm {
	t.Helper()
	emu := cvt.NewSafeEmulator(w, h)
	// Line feeds start a new line, as on a terminal that maps them (ONLCR):
	// bubbletea writes bare line feeds when its input isn't a terminal.
	if _, err := emu.WriteString(ansi.SetModeLineFeedNewLine); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = emu.Close() }) // ends the answer reader; nothing to report
	answers := make(chan string, 16)
	go func() { // until the emulator is closed
		buf := make([]byte, 256)
		for {
			n, err := emu.Read(buf)
			if err != nil {
				return
			}
			select {
			case answers <- string(buf[:n]):
			default: // an answer to the form's queries; the form gets none
			}
		}
	}()
	pty := ptytest.Open(t) // the screen reads the window size from it
	pty.SetSize(w, h)
	s := screen.New(emu, pty.TTY, nil)
	s.Enter()
	return &formTerm{t: t, emu: emu, pty: pty, s: s, keys: make(scriptedKeys), answers: answers}
}

// start runs f through RunForm and waits until it is idle.
func (ft *formTerm) start(f screen.Form) {
	ft.t.Helper()
	w, h := ft.emu.Width(), ft.emu.Height()
	ft.done = make(chan error, 1)
	go func() {
		ft.done <- ft.s.RunForm(context.Background(), f, ft.filter,
			tea.WithInput(ft.keys), tea.WithOutput(ft.emu), tea.WithWindowSize(w, h),
			// The renderer picks its sequences by TERM. Without insert
			// characters (ICH) it uses insert mode, which cvt lacks.
			tea.WithEnvironment([]string{"TERM=xterm-256color"}))
	}()
	settle()
}

// settle waits until the form is idle and its last frame drawn: the
// renderer draws on a ticker.
func settle() {
	synctest.Wait()
	time.Sleep(100 * time.Millisecond) // fake clock
	synctest.Wait()
}

// press types keys and waits until the form is idle again.
func (ft *formTerm) press(keys string) {
	ft.keys <- keys
	settle()
}

// wait returns RunForm's error once the form has ended, failing the test
// if it is still open.
func (ft *formTerm) wait() error {
	ft.t.Helper()
	close(ft.keys) // EOF, so the reader stops waiting to see whether a lone Esc starts a sequence
	synctest.Wait()
	var err error
	select {
	case err = <-ft.done:
	default:
		ft.t.Fatal("form still open after the last key")
	}
	// Fake clock only: lets the command goroutines bubbletea leaks on exit
	// (cursor blink) return before the bubble ends.
	time.Sleep(time.Second)
	return err
}

// scriptedKeys is terminal input: one chunk per Read, EOF once closed.
type scriptedKeys chan string

func (k scriptedKeys) Read(p []byte) (int, error) {
	chunk, ok := <-k
	if !ok {
		return 0, io.EOF
	}
	return copy(p, chunk), nil
}

// modeSet asks the terminal whether mode is set (DECRQM).
func (ft *formTerm) modeSet(mode ansi.DECMode) bool {
	ft.t.Helper()
	for len(ft.answers) > 0 { // answers to the form's own queries
		<-ft.answers
	}
	if _, err := ft.emu.WriteString(ansi.RequestMode(mode)); err != nil {
		ft.t.Fatal(err)
	}
	synctest.Wait()
	select {
	case answer := <-ft.answers:
		return answer == ansi.ReportMode(mode, ansi.ModeSet)
	default:
		ft.t.Fatalf("no answer to the mode request for %d", mode)
		return false
	}
}

// rows returns the screen's rows, without trailing spaces or blank rows.
func (ft *formTerm) rows() []string {
	rows := strings.Split(ansi.Strip(ft.emu.Render()), "\n")
	for i := range rows {
		rows[i] = strings.TrimRight(rows[i], " ")
	}
	for len(rows) > 0 && rows[len(rows)-1] == "" {
		rows = rows[:len(rows)-1]
	}
	return rows
}

// checkRows fails the test unless the screen shows want.
func (ft *formTerm) checkRows(when string, want []string) {
	ft.t.Helper()
	if got := ft.rows(); !slices.Equal(got, want) {
		ft.t.Errorf("%s: screen =\n%q\nwant\n%q", when, got, want)
	}
}

// checkScreen fails the test unless the screen shows want, with the
// cursor at column x of row y (both from 0).
func (ft *formTerm) checkScreen(want []string, x, y int) {
	ft.t.Helper()
	if got := ft.rows(); !slices.Equal(got, want) {
		ft.t.Errorf("screen =\n%q\nwant\n%q", got, want)
	}
	if got := ft.emu.CursorPosition(); got.X != x || got.Y != y {
		ft.t.Errorf("cursor at %v, want (%d,%d)", got, x, y)
	}
}

// fakeForm shows view until Enter submits it or Ctrl-C aborts it, and
// keeps the other keys and the pastes it gets.
type fakeForm struct {
	view   string
	keys   []string
	pastes []string
	height int // from the last WindowSizeMsg
	ended  bool
}

func (f *fakeForm) Init() tea.Cmd { return nil }

func (f *fakeForm) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		f.height = msg.Height
	case tea.PasteMsg:
		f.pastes = append(f.pastes, msg.Content)
	case tea.KeyPressMsg:
		if k := msg.String(); k == "enter" || k == "ctrl+c" {
			f.ended = true
			return tea.Quit
		}
		f.keys = append(f.keys, msg.String())
	}
	return nil
}

func (f *fakeForm) View() string {
	if f.ended {
		return ""
	}
	return f.view
}

// A form is drawn below the session's output, as much of it as fits above
// the form. Once it ends it is erased, and the output drawn again from the
// top, so later output carries on below it.
func TestFormDrawsBelowHistory(t *testing.T) {
	tests := map[string]struct {
		output     string
		during     []string
		after      []string
		x, y       int // the cursor after the form
		afterWrite []string
	}{
		"fits": {
			output: lines(1, 3),
			during: []string{"1", "2", "3", "F1", "F2"},
			after:  []string{"1", "2", "3"}, x: 0, y: 3,
			afterWrite: []string{"1", "2", "3", "next"},
		},
		"taller than the window": {
			output: lines(1, 12),
			during: []string{"5", "6", "7", "8", "9", "10", "11", "12", "F1", "F2"},
			after:  []string{"4", "5", "6", "7", "8", "9", "10", "11", "12"}, x: 0, y: 9,
			afterWrite: []string{"5", "6", "7", "8", "9", "10", "11", "12", "next"},
		},
		// The form starts on the cursor's row, as a form always has.
		"mid-line": {
			output: "1\n2\nopen",
			during: []string{"1", "2", "F1", "F2"},
			after:  []string{"1", "2", "open"}, x: 4, y: 2,
			afterWrite: []string{"1", "2", "opennext"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ft := newFormTerm(t, 20, 10)
				if _, err := io.WriteString(ft.s, tc.output); err != nil {
					t.Fatal(err)
				}

				ft.start(&fakeForm{view: "F1\nF2"})
				if got := ft.rows(); !slices.Equal(got, tc.during) {
					t.Errorf("during the form =\n%q\nwant\n%q", got, tc.during)
				}
				ft.press("\r")
				if err := ft.wait(); err != nil {
					t.Fatalf("RunForm = %v", err)
				}

				ft.checkScreen(tc.after, tc.x, tc.y)
				if _, err := io.WriteString(ft.s, "next\n"); err != nil {
					t.Fatal(err)
				}
				if got := ft.rows(); !slices.Equal(got, tc.afterWrite) {
					t.Errorf("after more output =\n%q\nwant\n%q", got, tc.afterWrite)
				}
			})
		})
	}
}

// A form taller than the window shows its last rows only, even when the
// cursor's line wraps, so no history row is left to draw above it.
func TestFormTallerThanWindowBelowWrappedLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 20, 10)
		long := strings.Repeat("x", 30) // the cursor's line: 2 rows at 20 columns
		if _, err := io.WriteString(ft.s, "1\n"+long); err != nil {
			t.Fatal(err)
		}
		var form []string
		for i := 1; i <= 12; i++ {
			form = append(form, fmt.Sprintf("F%d", i))
		}

		ft.start(&fakeForm{view: strings.Join(form, "\n")})
		ft.checkRows("during the form", form[2:])
		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}

		ft.checkScreen([]string{"1", long[:20], long[20:]}, 10, 2)
	})
}

// Keys and mouse reports as a terminal sends them.
const (
	pgUp      = "\x1b[5~"
	pgDown    = "\x1b[6~"
	wheelUp   = "\x1b[<64;1;1M"
	wheelDown = "\x1b[<65;1;1M"
)

// rowsOf returns the numbered rows from to to.
func rowsOf(from, to int) []string {
	return strings.Split(strings.TrimSuffix(lines(from, to), "\n"), "\n")
}

// PgUp scrolls the history back a page, keeping 2 rows of the last; PgDn
// scrolls forward again. Scrolled back, the form slides out of view below
// and the last row says how far below the end is. The form gets neither key.
func TestPageKeysScrollHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 10)
		if _, err := io.WriteString(ft.s, lines(1, 20)); err != nil {
			t.Fatal(err)
		}
		form := &fakeForm{view: "F1\nF2"}
		ft.start(form)
		atBottom := append(rowsOf(13, 20), "F1", "F2")
		ft.checkRows("at the bottom", atBottom)

		ft.press(pgUp) // 10 rows, less the status row and 2 kept
		ft.checkRows("one page back", append(rowsOf(7, 15), "── 7 rows below · PgDn or wheel to return ──"))
		ft.press(pgDown)
		ft.checkRows("back at the bottom", atBottom)

		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
		if len(form.keys) != 0 {
			t.Errorf("form got keys %q, want none", form.keys)
		}
	})
}

// The wheel scrolls 3 rows a step, back to the first row and no further,
// and forward to the bottom and no further.
func TestWheelScrollsHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 10)
		if _, err := io.WriteString(ft.s, lines(1, 20)); err != nil {
			t.Fatal(err)
		}
		form := &fakeForm{view: "F1\nF2"}
		ft.start(form)
		atBottom := append(rowsOf(13, 20), "F1", "F2")

		ft.press(wheelUp)
		ft.checkRows("one step back", append(rowsOf(11, 19), "── 3 rows below · PgDn or wheel to return ──"))
		ft.press(strings.Repeat(wheelUp, 5))
		ft.checkRows("at the first row", append(rowsOf(1, 9), "── 13 rows below · PgDn or wheel to return ──"))
		ft.press(wheelDown)
		ft.checkRows("one step forward", append(rowsOf(4, 12), "── 10 rows below · PgDn or wheel to return ──"))
		ft.press(strings.Repeat(wheelDown, 5))
		ft.checkRows("at the bottom", atBottom)

		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
		if len(form.keys) != 0 {
			t.Errorf("form got keys %q, want none", form.keys)
		}
	})
}

// Scrolled back, a key other than a scroll key returns to the bottom and
// is dropped, Esc included, so it can't leave the form by surprise.
// Ctrl-C still reaches the form.
func TestKeysWhileScrolledBack(t *testing.T) {
	tests := map[string]struct {
		key       string
		wantEnded bool
	}{
		"letter": {"x", false},
		"enter":  {"\r", false},
		"esc":    {"\x1b", false},
		"ctrl+c": {"\x03", true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ft := newFormTerm(t, 50, 10)
				if _, err := io.WriteString(ft.s, lines(1, 20)); err != nil {
					t.Fatal(err)
				}
				form := &fakeForm{view: "F1\nF2"}
				ft.start(form)
				ft.press(pgUp)

				ft.press(tc.key)

				if form.ended != tc.wantEnded {
					t.Fatalf("form ended = %v, want %v", form.ended, tc.wantEnded)
				}
				if !tc.wantEnded {
					ft.checkRows("after the key", append(rowsOf(13, 20), "F1", "F2"))
					ft.press("\r")
				}
				if err := ft.wait(); err != nil {
					t.Fatalf("RunForm = %v", err)
				}
				if len(form.keys) != 0 {
					t.Errorf("form got keys %q, want none", form.keys)
				}
				ft.checkScreen(rowsOf(12, 20), 0, 9) // the final view is the tail
			})
		})
	}
}

// Scrolled back, a paste returns to the bottom and reaches the form: it is
// deliberate, such as text copied from the history, unlike a stray key.
func TestPasteWhileScrolledBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 10)
		if _, err := io.WriteString(ft.s, lines(1, 20)); err != nil {
			t.Fatal(err)
		}
		form := &fakeForm{view: "F1\nF2"}
		ft.start(form)
		ft.press(pgUp)

		ft.press(ansi.BracketedPasteStart + "pasted" + ansi.BracketedPasteEnd)

		ft.checkRows("after the paste", append(rowsOf(13, 20), "F1", "F2"))
		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
		if want := []string{"pasted"}; !slices.Equal(form.pastes, want) {
			t.Errorf("form's pastes = %q, want %q", form.pastes, want)
		}
	})
}

// The caller's filter sees messages after the screen has handled its own:
// never a scroll key, nor a key dropped while scrolled back.
func TestFilterRunsAfterScreen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 10)
		if _, err := io.WriteString(ft.s, lines(1, 20)); err != nil {
			t.Fatal(err)
		}
		var seen []string
		ft.filter = func(_ tea.Model, msg tea.Msg) tea.Msg {
			if key, ok := msg.(tea.KeyPressMsg); ok {
				seen = append(seen, key.String())
			}
			return msg
		}
		ft.start(&fakeForm{view: "F1\nF2"})

		for _, key := range []string{pgUp, "x", "y", pgDown, "\r"} {
			ft.press(key)
		}

		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
		if want := []string{"y", "enter"}; !slices.Equal(seen, want) {
			t.Errorf("filter saw %q, want %q", seen, want)
		}
	})
}

// Mouse reporting is on while a form shows the history, for the wheel, and
// off once the form ends, and whenever the history isn't drawn. Clicks and
// motion reach neither the form nor the caller's filter.
func TestMouseReporting(t *testing.T) {
	tests := map[string]struct {
		sized      bool
		wantDuring bool
	}{
		"history drawn":  {sized: true, wantDuring: true},
		"no window size": {sized: false, wantDuring: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ft := newFormTerm(t, 50, 10)
				if !tc.sized {
					ft.pty.SetSize(0, 0) // a terminal that doesn't know its size
				}
				var mice []string
				ft.filter = func(_ tea.Model, msg tea.Msg) tea.Msg {
					if mouse, ok := msg.(tea.MouseMsg); ok {
						mice = append(mice, mouse.String())
					}
					return msg
				}
				ft.start(&fakeForm{view: "F1\nF2"})

				for _, mode := range []ansi.DECMode{ansi.ModeMouseButtonEvent, ansi.ModeMouseExtSgr} {
					if got := ft.modeSet(mode); got != tc.wantDuring {
						t.Errorf("mode %d set during the form = %v, want %v", mode, got, tc.wantDuring)
					}
				}
				ft.press("\x1b[<0;5;5M\x1b[<32;6;5M\x1b[<0;6;5m") // click, drag, release
				if tc.sized && len(mice) > 0 {
					t.Errorf("filter saw mouse messages %q, want none", mice)
				}
				ft.press("\r")
				if err := ft.wait(); err != nil {
					t.Fatalf("RunForm = %v", err)
				}
				for _, mode := range []ansi.DECMode{ansi.ModeMouseButtonEvent, ansi.ModeMouseAnyEvent, ansi.ModeMouseExtSgr} {
					if ft.modeSet(mode) {
						t.Errorf("mode %d set after the form", mode)
					}
				}
			})
		})
	}
}

// Once the history outgrows the window, the form's frame draws the pinned
// header above it. After the form the scroll region below the header is
// set again, so later output scrolls under the header.
func TestFormWithPinnedHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 20)
		ft.s.Pin(header)
		if _, err := io.WriteString(ft.s, lines(1, 30)); err != nil {
			t.Fatal(err)
		}

		ft.start(&fakeForm{view: "F1\nF2"})
		ft.checkRows("during the form", slices.Concat(header, rowsOf(20, 30), []string{"F1", "F2"}))
		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}

		ft.checkScreen(slices.Concat(header, rowsOf(19, 30)), 0, 19)
		if _, err := io.WriteString(ft.s, "next\n"); err != nil {
			t.Fatal(err)
		}
		ft.checkRows("after more output", slices.Concat(header, rowsOf(20, 30), []string{"next"}))
	})
}

// While pinned, scrolling back stops at the first row after Pin: the output
// before it is what the header stands for.
func TestScrollBackWhilePinnedStopsAtPin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 20)
		if _, err := io.WriteString(ft.s, lines(1, 10)); err != nil {
			t.Fatal(err)
		}
		ft.s.Pin(header)
		if _, err := io.WriteString(ft.s, lines(11, 30)); err != nil {
			t.Fatal(err)
		}

		ft.start(&fakeForm{view: "F1\nF2"})
		ft.press(strings.Repeat(wheelUp, 10))
		ft.checkRows("at the first row", slices.Concat(header, rowsOf(11, 22),
			[]string{"── 10 rows below · PgDn or wheel to return ──"}))

		ft.press("\x03")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
	})
}

// resize makes the terminal w×h, as a window resize does, and reports the
// new size to the form, as the terminal would (CSI 8 t).
func (ft *formTerm) resize(w, h int) {
	ft.emu.Resize(w, h)
	ft.pty.SetSize(w, h)
	ft.press(fmt.Sprintf("\x1b[8;%d;%dt", h, w))
}

// A resize during a form draws the frame again at the new size, pinning the
// header or not as the size requires; the form gets the height left below
// the header.
func TestResizeDuringForm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ft := newFormTerm(t, 50, 20)
		ft.s.Pin(header)
		if _, err := io.WriteString(ft.s, lines(1, 30)); err != nil {
			t.Fatal(err)
		}
		form := &fakeForm{view: "F1\nF2"}
		ft.start(form)
		if form.height != 13 {
			t.Errorf("form height = %d, want 13 (20 rows less the header)", form.height)
		}

		ft.resize(50, 15) // too short to pin
		ft.checkRows("too short to pin", slices.Concat(rowsOf(18, 30), []string{"F1", "F2"}))
		if form.height != 15 {
			t.Errorf("form height = %d, want 15", form.height)
		}
		ft.resize(50, 20)
		ft.checkRows("pinned again", slices.Concat(header, rowsOf(20, 30), []string{"F1", "F2"}))
		if form.height != 13 {
			t.Errorf("form height = %d, want 13", form.height)
		}

		ft.press("\r")
		if err := ft.wait(); err != nil {
			t.Fatalf("RunForm = %v", err)
		}
		ft.checkScreen(slices.Concat(header, rowsOf(19, 30)), 0, 19)
	})
}
