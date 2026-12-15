package screen_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// The sequences are the spec: entering clears the alternate screen, and
// leaving clears it before switching back, so nothing of the session stays
// in the terminal's memory of it.
const (
	enter = "\x1b[?1049h\x1b[H\x1b[2J"
	leave = "\x1b[H\x1b[2J\x1b[?1049l"
)

func TestEnterLeaveReenter(t *testing.T) {
	tests := []struct {
		name       string
		ops        func(*screen.Screen)
		want       string
		wantActive bool
	}{
		{"enter", func(s *screen.Screen) { s.Enter() }, enter, true},
		{"enter twice", func(s *screen.Screen) { s.Enter(); s.Enter() }, enter, true},
		{"enter then leave", func(s *screen.Screen) { s.Enter(); s.Leave() }, enter + leave, false},
		{"leave twice", func(s *screen.Screen) { s.Enter(); s.Leave(); s.Leave() }, enter + leave, false},
		{"leave when not active", func(s *screen.Screen) { s.Leave() }, "", false},
		{"reenter when active", func(s *screen.Screen) { s.Enter(); s.Reenter() }, enter + enter, true},
		{"reenter when not active", func(s *screen.Screen) { s.Reenter() }, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			s := screen.New(&out, nil, nil)

			tt.ops(s)

			if got := out.String(); got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
			if got := s.Active(); got != tt.wantActive {
				t.Errorf("Active() = %v, want %v", got, tt.wantActive)
			}
		})
	}
}

func TestWritePassesOutputThrough(t *testing.T) {
	var out bytes.Buffer
	s := screen.New(&out, nil, nil)

	const want = "plain \x1b text\n"

	n, err := fmt.Fprint(s, want)

	if err != nil || n != len(want) {
		t.Errorf("Fprint = %d, %v; want %d, nil", n, err, len(want))
	}
	if got := out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestSessionLeavesWhenFnReturns(t *testing.T) {
	errQuit := errors.New("quit with error")
	tests := []struct {
		name    string
		onAlt   bool
		fnErr   error
		want    string
		wantErr error
	}{
		{"alternate screen, nil", true, nil, enter + "session\n" + leave, nil},
		{"alternate screen, error", true, errQuit, enter + "session\n" + leave, errQuit},
		{"normal screen, nil", false, nil, "session\n", nil},
		{"normal screen, error", false, errQuit, "session\n", errQuit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			s := screen.New(&out, nil, nil)

			err := s.Session(tt.onAlt, func() error {
				if got := s.Active(); got != tt.onAlt {
					t.Errorf("Active() inside session = %v, want %v", got, tt.onAlt)
				}
				fmt.Fprint(s, "session\n")
				return tt.fnErr
			})

			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Errorf("Session() error = %v, want %v", err, tt.wantErr)
			}
			if got := out.String(); got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
			if s.Active() {
				t.Error("still on the alternate screen after Session")
			}
		})
	}
}

// A panic leaves the alternate screen before it unwinds further, so its
// trace prints on the normal screen.
func TestSessionLeavesOnPanic(t *testing.T) {
	var out bytes.Buffer
	s := screen.New(&out, nil, nil)

	recovered := func() (r any) {
		defer func() { r = recover() }()
		_ = s.Session(true, func() error { panic("boom") }) // panics; no error to see
		return nil
	}()

	if recovered != "boom" {
		t.Errorf("recovered %v, want the panic to propagate", recovered)
	}
	if got, want := out.String(), enter+leave; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestForegroundRunsFnWithLiveContext(t *testing.T) {
	errOp := errors.New("operation failed")
	s := screen.New(&bytes.Buffer{}, nil, nil)

	err := s.Foreground(t.Context(), func(ctx context.Context) error {
		if ctx.Err() != nil {
			t.Errorf("fn's context is done: %v", ctx.Err())
		}
		return errOp
	})

	if !errors.Is(err, errOp) {
		t.Errorf("Foreground() error = %v, want %v", err, errOp)
	}
}

// Outside forms, nothing typed is shown: an alternate-screen session turns
// echo off, and every way out puts the terminal's mode back.
func TestSessionQuietsTerminal(t *testing.T) {
	tests := []struct {
		name string
		fn   func() error
	}{
		{"returns", func() error { return nil }},
		{"returns an error", func() error { return errors.New("quit with error") }},
		{"panics", func() error { panic("boom") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pty := ptytest.Open(t)
			original := pty.Mode()
			s := screen.New(&bytes.Buffer{}, pty.TTY, nil)
			var shown string

			func() {
				defer func() { _ = recover() }() // the panic case; TestSessionLeavesOnPanic checks it propagates
				_ = s.Session(true, func() error {
					pty.Type("secret")
					shown = pty.Shown()
					return tt.fn()
				})
			}()

			if strings.Contains(shown, "secret") {
				t.Errorf("terminal showed %q during the session; want typing hidden", shown)
			}
			if got := pty.Mode(); got != original {
				t.Errorf("mode after Session = %+v, want %+v", got, original)
			}
		})
	}
}

// Accessible mode stays on the normal screen, where its prompts read whole
// lines and echo what is typed.
func TestSessionOnNormalScreenLeavesTerminalAlone(t *testing.T) {
	pty := ptytest.Open(t)
	original := pty.Mode()
	s := screen.New(&bytes.Buffer{}, pty.TTY, nil)

	_ = s.Session(false, func() error {
		if got := pty.Mode(); got != original {
			t.Errorf("mode inside Session = %+v, want %+v", got, original)
		}
		return nil
	})
}

func TestEnterLeaveQuietTerminal(t *testing.T) {
	tests := []struct {
		name     string
		ops      func(*screen.Screen)
		wantEcho bool
	}{
		{"enter", func(s *screen.Screen) { s.Enter() }, false},
		{"enter then leave", func(s *screen.Screen) { s.Enter(); s.Leave() }, true},
		{"enter twice then leave", func(s *screen.Screen) { s.Enter(); s.Enter(); s.Leave() }, true},
		{"reenter", func(s *screen.Screen) { s.Enter(); s.Reenter() }, false},
		{"leave then enter again", func(s *screen.Screen) { s.Enter(); s.Leave(); s.Enter() }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pty := ptytest.Open(t)
			original := pty.Mode()
			s := screen.New(&bytes.Buffer{}, pty.TTY, nil)

			tt.ops(s)

			got := pty.Mode()
			if echo := got.Lflag&unix.ECHO != 0; echo != tt.wantEcho {
				t.Errorf("echo = %v, want %v", echo, tt.wantEcho)
			}
			if tt.wantEcho && got != original {
				t.Errorf("mode = %+v, want %+v", got, original)
			}
		})
	}
}
