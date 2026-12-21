package screen

import (
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// history is the session's output, kept to draw it again after something
// cleared the screen. Not safe for concurrent use.
type history struct {
	lines []string // complete lines
	open  string   // the line being written, not yet ended
	// rows are lines wrapped at width, so a redraw wraps only the open
	// line, unless the window's width has changed.
	rows  []string
	width int
}

// add appends output to the history, tabs expanded, and returns it as it
// is to be shown.
func (h *history) add(text string) string {
	shown := expandTabs(text, h.open)
	text = shown
	for {
		line, rest, ended := strings.Cut(text, "\n")
		h.open += line
		if !ended {
			return shown
		}
		h.lines = append(h.lines, h.open)
		if h.width > 0 {
			h.rows = append(h.rows, wrap(h.open, h.width)...)
		}
		h.open, text = "", rest
	}
}

// tail returns the last n rows of the history wrapped at width w, as the
// terminal wraps it. The last row is the open line, where the cursor is.
func (h *history) tail(w, n int) []string {
	if w != h.width {
		h.rows, h.width = nil, w
		for _, line := range h.lines {
			h.rows = append(h.rows, wrap(line, w)...)
		}
	}
	rows := slices.Concat(h.rows[max(0, len(h.rows)-n):], wrap(h.open, w))
	return rows[max(0, len(rows)-n):]
}

// wrap breaks line into rows at width w.
func wrap(line string, w int) []string {
	return strings.Split(ansi.Hardwrap(line, w, true), "\n")
}

// expandTabs replaces each tab in text with spaces up to the next multiple
// of 8 columns. text continues open, the line being written.
func expandTabs(text, open string) string {
	if !strings.Contains(text, "\t") {
		return text
	}
	var b strings.Builder
	col := ansi.StringWidth(open)
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteByte('\n')
			col = 0
		}
		for j, piece := range strings.Split(line, "\t") {
			if j > 0 {
				stop := 8 - col%8
				b.WriteString(strings.Repeat(" ", stop))
				col += stop
			}
			b.WriteString(piece)
			col += ansi.StringWidth(piece)
		}
	}
	return b.String()
}
