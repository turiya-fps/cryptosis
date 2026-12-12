package ui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/sanitize"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// headingWidth is the width of a heading rule, in runes: narrow enough for
// an 80-column terminal.
const headingWidth = 60

// spacingWriter passes output through unchanged and remembers how many
// newlines ended it, so blankLine can separate steps with exactly one blank
// line. It never alters what is written: plaintext and keys shown on screen
// keep their own blank lines. Not safe for concurrent use.
type spacingWriter struct {
	w        io.Writer
	trailing int // newlines at the end of the output so far, up to 2
}

// newSpacingWriter wraps w, whose output starts at the start of a line.
func newSpacingWriter(w io.Writer) *spacingWriter {
	return &spacingWriter{w: w, trailing: 1}
}

func (s *spacingWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	written := p[:n]
	trimmed := bytes.TrimRight(written, "\n")
	newlines := len(written) - len(trimmed)
	if len(trimmed) == 0 {
		newlines += s.trailing
	}
	s.trailing = min(newlines, 2)
	return n, err
}

// blankLine ends the current line and leaves one blank line, unless the
// output already ends that way. Writers other than spacingWriter (tests)
// get a single newline.
func (a *App) blankLine() {
	spacing, tracked := a.out.(*spacingWriter)
	if !tracked {
		fmt.Fprintln(a.out)
		return
	}
	fmt.Fprint(a.out, strings.Repeat("\n", 2-spacing.trailing))
}

// printHeading starts the output of a screen or action with a rule naming
// it, so each step stands apart from the one before.
func (a *App) printHeading(title string) {
	title = sanitize.Line(title)
	fill := max(headingWidth-utf8.RuneCountInString(title)-4, 2)
	a.blankLine()
	fmt.Fprintf(a.out, "── %s %s\n", title, strings.Repeat("─", fill))
	a.blankLine()
}

// printGPGOutput shows text gpg wrote, sanitized, indented and set off by
// blank lines, so it reads as gpg's output rather than cryptosis's.
func (a *App) printGPGOutput(text string) {
	text = strings.TrimRight(sanitize.Text(text), "\n")
	if strings.TrimSpace(text) == "" {
		return
	}
	var block strings.Builder
	for line := range strings.SplitSeq(text, "\n") {
		if line != "" {
			block.WriteString("  " + line)
		}
		block.WriteString("\n")
	}
	a.blankLine()
	fmt.Fprint(a.out, block.String())
	a.blankLine()
}

// prompt is a form that sets the spacing state when it finishes: huh draws
// to the terminal itself, so its output never passes through spacingWriter.
type prompt struct {
	*huh.Form
	out        io.Writer
	accessible bool
	screen     *screen.Screen // nil: run as a plain form
}

// Run runs the form. huh leaves the cursor at the start of a line; in
// accessible mode, after a blank line it prints itself (huh v2.0.3 form.go).
func (p prompt) Run() error {
	err := p.run()
	if spacing, tracked := p.out.(*spacingWriter); tracked {
		spacing.trailing = 1
		if p.accessible {
			spacing.trailing = 2
		}
	}
	return err
}

// run runs the form as a foreground operation of the session, so an exit
// signal cancels it and the terminal is restored before the session exits.
// bubbletea's own signal handler is off: it would end the form on SIGTERM
// as if submitted (QuitMsg). Accessible forms read lines in cooked mode and
// ignore a context, so they run as before.
func (p prompt) run() error {
	if p.screen == nil || p.accessible {
		return p.Form.Run()
	}
	// WithProgramOptions replaces huh's defaults, so its output (stderr) is restated.
	p.WithProgramOptions(tea.WithOutput(os.Stderr), tea.WithoutSignalHandler())
	// Forms take no context from their callers: the session's signals are
	// the only reason to cancel one.
	return p.screen.Foreground(context.Background(), p.RunWithContext)
}
