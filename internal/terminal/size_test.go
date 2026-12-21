package terminal_test

import (
	"os"
	"testing"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/terminal"
)

func TestSize(t *testing.T) {
	tests := map[string]struct {
		file         func(t *testing.T) *os.File
		wantW, wantH int
		wantOK       bool
	}{
		"terminal": {
			file: func(t *testing.T) *os.File {
				pty := ptytest.Open(t)
				pty.SetSize(80, 24)
				return pty.TTY
			},
			wantW: 80, wantH: 24, wantOK: true,
		},
		// A new pty, or a terminal that doesn't know its size.
		"terminal without a size": {
			file: func(t *testing.T) *os.File { return ptytest.Open(t).TTY },
		},
		"not a terminal": {
			file: func(t *testing.T) *os.File {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = r.Close(), w.Close() }) // the test is over
				return r
			},
		},
		"none": {file: func(*testing.T) *os.File { return nil }},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			w, h, ok := terminal.Size(tc.file(t))

			if w != tc.wantW || h != tc.wantH || ok != tc.wantOK {
				t.Errorf("Size = %d, %d, %v; want %d, %d, %v", w, h, ok, tc.wantW, tc.wantH, tc.wantOK)
			}
		})
	}
}
