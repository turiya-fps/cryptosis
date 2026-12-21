package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// Leaving a form erases it, as submitting does: after the same keys, an
// aborted form leaves the terminal exactly as a submitted one, and the caller
// sees ErrUserAborted.
func TestAbortedFormIsErasedAsSubmitted(t *testing.T) {
	fields := map[string]struct {
		field func() huh.Field
		keys  []string // typed before leaving
	}{
		"text":         {func() huh.Field { return huh.NewText() }, []string{"hi"}},
		"input":        {func() huh.Field { return huh.NewInput() }, []string{"hi"}},
		"select":       {func() huh.Field { return huh.NewSelect[string]().Options(huh.NewOptions("a", "b")...) }, []string{"j"}},
		"multi-select": {func() huh.Field { return huh.NewMultiSelect[string]().Options(huh.NewOptions("a", "b")...) }, []string{"j"}},
		"confirm":      {func() huh.Field { return huh.NewConfirm() }, nil},
	}
	abortKeys := map[string]string{
		"ctrl+c": "\x03",
		"esc":    "\x1b",
	}
	for name, tc := range fields {
		submitted, err := runScripted(t, tc.field(), append(tc.keys, "\r")...)
		if err != nil {
			t.Fatalf("%s: submit: %v", name, err)
		}
		for keyName, abort := range abortKeys {
			t.Run(name+"/"+keyName, func(t *testing.T) {
				got, err := runScripted(t, tc.field(), append(tc.keys, abort)...)
				if !errors.Is(err, huh.ErrUserAborted) {
					t.Errorf("err = %v, want %v", err, huh.ErrUserAborted)
				}
				if got != submitted {
					t.Errorf("output differs from a submitted form's:\n got %q\nwant %q", tail(got), tail(submitted))
				}
			})
		}
	}
}

// Esc leaves a form as Ctrl-C does, unless the focused field is using Esc
// itself: a select sets its filter with it while filtering, and clears a set
// filter with it.
func TestAbortFilterLeavesEscToFieldsThatUseIt(t *testing.T) {
	var (
		esc   = tea.KeyPressMsg{Code: tea.KeyEscape}
		ctrlC = tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		slash = tea.KeyPressMsg{Code: '/', Text: "/"}
		a     = tea.KeyPressMsg{Code: 'a', Text: "a"}
	)
	selectField := func() huh.Field { return huh.NewSelect[string]().Options(huh.NewOptions("a", "b")...) }
	multiField := func() huh.Field { return huh.NewMultiSelect[string]().Options(huh.NewOptions("a", "b")...) }
	tests := map[string]struct {
		field  func() huh.Field
		before []tea.Msg // keys the field gets first
		msg    tea.Msg
		want   tea.Msg
	}{
		"esc in a text box":                     {func() huh.Field { return huh.NewText() }, nil, esc, ctrlC},
		"esc in an input":                       {func() huh.Field { return huh.NewInput() }, nil, esc, ctrlC},
		"esc in a confirm":                      {func() huh.Field { return huh.NewConfirm() }, nil, esc, ctrlC},
		"esc in a select":                       {selectField, nil, esc, ctrlC},
		"esc in a select while filtering":       {selectField, []tea.Msg{slash, a}, esc, esc},
		"esc in a select with a filter set":     {selectField, []tea.Msg{slash, a, esc}, esc, esc},
		"esc in a select after clearing":        {selectField, []tea.Msg{slash, a, esc, esc}, esc, ctrlC},
		"esc in a multi-select":                 {multiField, nil, esc, ctrlC},
		"esc in a multi-select while filtering": {multiField, []tea.Msg{slash, a}, esc, esc},
		"esc in a multi-select with a filter":   {multiField, []tea.Msg{slash, a, esc}, esc, esc},
		"other keys pass":                       {func() huh.Field { return huh.NewText() }, nil, a, a},
		"interrupt becomes quit":                {func() huh.Field { return huh.NewText() }, nil, tea.InterruptMsg{}, tea.QuitMsg{}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			field := tc.field()
			huh.NewForm(huh.NewGroup(field)) // gives the field its keymap
			field.Focus()
			for _, msg := range tc.before {
				field.Update(msg)
			}
			got := abortFilter(func() huh.Field { return field })(nil, tc.msg)
			if got != tc.want {
				t.Errorf("abortFilter(%#v) = %#v, want %#v", tc.msg, got, tc.want)
			}
		})
	}
}

// runScripted runs a one-field form through runForm, typing each chunk once
// the form is idle, and returns what it drew.
func runScripted(t *testing.T, field huh.Field, chunks ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	var err error
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		in := make(scriptedKeys)
		done := make(chan error, 1)
		go func() {
			done <- runForm(ctx, screen.New(io.Discard, nil, nil), huh.NewForm(huh.NewGroup(field)),
				tea.WithInput(in), tea.WithOutput(&out), tea.WithWindowSize(60, 20))
		}()
		for _, chunk := range chunks {
			synctest.Wait()
			in <- chunk
		}
		synctest.Wait()
		close(in) // EOF, so the reader stops waiting to see whether a lone Esc starts a sequence
		synctest.Wait()
		select {
		case err = <-done:
		default: // the keys left the form open: close it and say so
			cancel()
			err = errors.Join(errFormStillOpen, <-done)
		}
		// Fake clock only: lets the command goroutines bubbletea leaks on
		// exit (cursor blink, 530 ms) return before the bubble ends.
		time.Sleep(time.Second)
	})
	return out.String(), err
}

var errFormStillOpen = errors.New("form still open after the last key")

// scriptedKeys is terminal input: one chunk per Read, EOF once closed.
type scriptedKeys chan string

func (k scriptedKeys) Read(p []byte) (int, error) {
	chunk, ok := <-k
	if !ok {
		return 0, io.EOF
	}
	return copy(p, chunk), nil
}

// tail keeps a failure message readable; the end is where frames differ.
func tail(s string) string {
	return s[max(0, len(s)-120):]
}

// In a session, scroll keys never reach the form, and keys typed while
// scrolled back return to the form without acting: Esc doesn't leave it and
// j doesn't move a select's cursor.
func TestScrollingInSessionForm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pty := ptytest.Open(t)
		pty.SetSize(60, 20)
		scr := screen.New(io.Discard, pty.TTY, nil)
		scr.Enter()
		defer scr.Leave()
		fmt.Fprint(scr, strings.Repeat("output\n", 40))
		var choice string
		field := huh.NewSelect[string]().Options(huh.NewOptions("a", "b")...).Value(&choice)
		in := make(scriptedKeys)
		done := make(chan error, 1)
		go func() {
			done <- runForm(t.Context(), scr, huh.NewForm(huh.NewGroup(field)),
				tea.WithInput(in), tea.WithOutput(io.Discard), tea.WithWindowSize(60, 20))
		}()

		for _, key := range []string{"\x1b[5~", "j", "\x1b[5~", "\x1b", "\r"} {
			synctest.Wait()
			in <- key
			time.Sleep(100 * time.Millisecond) // fake clock: a lone Esc is read as Esc after a pause
		}
		synctest.Wait()
		close(in)
		synctest.Wait()

		var err error
		select {
		case err = <-done:
		default:
			t.Fatal("form still open after the last key")
		}
		if err != nil {
			t.Errorf("runForm = %v, want the form submitted", err)
		}
		if choice != "a" {
			t.Errorf("choice = %q, want %q", choice, "a")
		}
		time.Sleep(time.Second) // fake clock: lets bubbletea's leaked command goroutines return
	})
}
