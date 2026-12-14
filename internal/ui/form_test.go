package ui

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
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

// runScripted runs a one-field form through runForm, typing each chunk once
// the form is idle, and returns what it drew.
func runScripted(t *testing.T, field huh.Field, chunks ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	var err error
	synctest.Test(t, func(t *testing.T) {
		in := make(scriptedKeys)
		done := make(chan error, 1)
		go func() {
			done <- runForm(t.Context(), huh.NewForm(huh.NewGroup(field)),
				tea.WithInput(in), tea.WithOutput(&out), tea.WithWindowSize(60, 20))
		}()
		for _, chunk := range chunks {
			synctest.Wait()
			in <- chunk
		}
		synctest.Wait()
		close(in) // EOF, so the reader stops waiting to see whether a lone Esc starts a sequence
		err = <-done
		// Fake clock only: lets the command goroutines bubbletea leaks on
		// exit (cursor blink, 530 ms) return before the bubble ends.
		time.Sleep(time.Second)
	})
	return out.String(), err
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

// tail keeps a failure message readable; the end is where frames differ.
func tail(s string) string {
	return s[max(0, len(s)-120):]
}
