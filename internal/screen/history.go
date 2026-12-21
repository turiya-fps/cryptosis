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
	// marked is how many complete lines are marked, the output a pinned
	// header stands for; markedRows is their number of rows at width.
	marked, markedRows int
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
	total := h.count(w)
	return h.slice(w, max(0, total-n), total)
}

// count returns the number of rows of the history wrapped at width w, the
// open line's included.
func (h *history) count(w int) int {
	h.rewrap(w)
	return len(h.rows) + len(wrap(h.open, w))
}

// slice returns rows from up to to (not included) of the history wrapped at
// width w; none when from is not below to.
func (h *history) slice(w, from, to int) []string {
	h.rewrap(w)
	from = min(from, to)
	rows := slices.Clone(h.rows[min(from, len(h.rows)):min(to, len(h.rows))])
	if to > len(h.rows) {
		open := wrap(h.open, w)
		rows = append(rows, open[max(0, from-len(h.rows)):to-len(h.rows)]...)
	}
	return rows
}

// mark marks the complete lines so far.
func (h *history) mark() {
	h.marked, h.markedRows = len(h.lines), len(h.rows) // rows are complete once wrapped
}

// markedCount returns the number of rows of the marked lines wrapped at
// width w.
func (h *history) markedCount(w int) int {
	h.rewrap(w)
	return h.markedRows
}

// rewrap wraps the complete lines at width w, unless already wrapped at it.
func (h *history) rewrap(w int) {
	if w == h.width {
		return
	}
	h.rows, h.width = nil, w
	for i, line := range h.lines {
		if i == h.marked {
			h.markedRows = len(h.rows)
		}
		h.rows = append(h.rows, wrap(line, w)...)
	}
	if h.marked == len(h.lines) {
		h.markedRows = len(h.rows)
	}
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
