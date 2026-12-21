package screen

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/turiya-fps/cryptosis/internal/terminal"
)

// Form is what RunForm draws below the session's history. It keeps its own
// state: Update returns only the command.
type Form interface {
	Init() tea.Cmd
	Update(tea.Msg) tea.Cmd
	View() string
}

// RunForm runs f in its own bubbletea program, drawn below the session's
// history. filter, which may be nil, sees each message after the screen
// has; opts set the program's input and output. It returns the program's
// error. bubbletea's own signal handler is off: it would end the form on
// SIGTERM as if submitted, while the screen handles the session's signals.
//
// The form is drawn on the whole window, the pinned header included, so a
// resize is drawn as any other frame; the scroll region is set again once
// the form has ended, for the output that follows. Without a window size,
// or off the alternate screen, the form is drawn alone.
func (s *Screen) RunForm(ctx context.Context, f Form, filter func(tea.Model, tea.Msg) tea.Msg, opts ...tea.ProgramOption) error {
	m := &frame{s: s, form: f}
	s.mu.Lock()
	if w, h, ok := terminal.Size(s.in); ok && s.active {
		m.history, m.w, m.h = true, w, h
		if s.pinned {
			s.write(resetRegionSeq)
			s.pinned = false
		}
		s.write(clearSeq)
	}
	s.mu.Unlock()
	opts = append(opts, tea.WithContext(ctx), tea.WithoutSignalHandler(), tea.WithFilter(func(model tea.Model, msg tea.Msg) tea.Msg {
		if m.history {
			if msg = m.scroll(msg); msg == nil {
				return nil
			}
		}
		if filter != nil {
			return filter(model, msg)
		}
		return msg
	}))
	if _, err := tea.NewProgram(m, opts...).Run(); err != nil {
		return err
	}
	m.end()
	return nil
}

// frame is RunForm's model: the pinned header, then the session's history
// above the form. Used on bubbletea's event loop only.
type frame struct {
	s    *Screen
	form Form
	// history: the frame draws the session's history, in a w×h window.
	history bool
	w, h    int
	// offset is how many rows the view is scrolled back from the bottom.
	offset int
	// area is the number of rows below the header, as last drawn.
	area int
}

// scrolled makes bubbletea draw the frame again after a scroll, which the
// form never sees.
type scrolled struct{}

func (m *frame) Init() tea.Cmd { return m.form.Init() }

func (m *frame) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case scrolled:
		return m, nil
	case tea.WindowSizeMsg:
		if m.history {
			// The renderer has the whole window; the form gets the rows
			// below the header, which size huh's groups.
			m.w, m.h = msg.Width, msg.Height
			msg.Height = m.s.area(m.w, m.h)
		}
		return m, m.form.Update(msg)
	}
	return m, m.form.Update(msg)
}

// scroll handles the scroll keys and the wheel, which it turns into
// scrolled, drops the other mouse messages, and passes on the rest. A paste
// returns to the form and reaches it: unlike a stray key, it is deliberate.
func (m *frame) scroll(msg tea.Msg) tea.Msg {
	// A page is what a scrolled view shows above its status row, less 2
	// rows kept from the last.
	page := max(1, m.area-3)
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch k := msg.String(); {
		case k == "pgup":
			return m.scrollBy(page)
		case k == "pgdown":
			return m.scrollBy(-page)
		case m.offset > 0 && k != "ctrl+c":
			// Back to the form; the key, typed at a form not in view, is
			// dropped.
			m.offset = 0
			return scrolled{}
		}
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			return m.scrollBy(wheelStep)
		case tea.MouseWheelDown:
			return m.scrollBy(-wheelStep)
		}
	case tea.PasteMsg:
		m.offset = 0
	case tea.MouseClickMsg, tea.MouseReleaseMsg, tea.MouseMotionMsg:
		return nil // reported only for the wheel
	}
	return msg
}

// wheelStep is how many rows a step of the mouse wheel scrolls.
const wheelStep = 3

// scrollBy scrolls back n rows, or forward for negative n. View clamps the
// offset at the first row, as only it knows the form's height.
func (m *frame) scrollBy(n int) tea.Msg {
	m.offset = max(0, m.offset+n)
	return scrolled{}
}

func (m *frame) View() tea.View {
	form := m.form.View()
	v := tea.NewView(form)
	v.ReportFocus = true // as huh's own runner does
	if !m.history {
		return v
	}
	v.MouseMode = tea.MouseModeCellMotion // for the wheel
	var content string
	content, m.area, m.offset = m.s.frameView(m.w, m.h, form, m.offset)
	v.SetContent(content)
	return v
}

// end leaves the cursor where later output carries on: the renderer has
// left it at the start of the final view's last row, the history's open
// line, and erased that row. When pinned, it sets the scroll region below
// the header, for the output that follows.
func (m *frame) end() {
	if !m.history {
		return
	}
	s := m.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinsLocked(m.w, m.h) {
		// The final view filled the window. Setting the region moves the
		// cursor home: back to the last row.
		s.write(ansi.SetTopBottomMargins(headerRows+1, m.h) + ansi.CursorPosition(1, m.h))
		s.pinned = true
	}
	total := s.history.count(m.w)
	s.write(s.history.slice(m.w, total-1, total)[0])
}

// area returns the number of rows a w×h window has below the header.
func (s *Screen) area(w, h int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinsLocked(w, h) {
		return h - headerRows
	}
	return h
}

// frameView returns a frame for a w×h window, and the number of rows it
// has below the header, if pinned. Below the header is the column: the
// history rows above the cursor's row, then the form; when pinned, the
// history rows start after the marked output, which the header stands for.
// Scrolled back offset rows, the column ends that many rows above its
// bottom, above a status row; the offset returned is clamped, so the
// column's first row shows and no more. Once the form is empty, the frame
// is the history tail.
func (s *Screen) frameView(w, h int, form string, offset int) (frame string, area, clamped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	area = h
	var rows []string
	first := 0 // the column's first history row
	if s.pinsLocked(w, h) {
		area -= headerRows
		rows = s.headerLocked(w)
		first = s.history.markedCount(w)
	}
	total := s.history.count(w)
	if form == "" {
		rows = append(rows, s.history.slice(w, max(first, total-area), total)...)
		return strings.Join(rows, "\n"), area, 0
	}
	formRows := strings.Split(form, "\n")
	above := total - 1 - first // the column's history rows, above the cursor's row
	column := above + len(formRows)
	if column <= area {
		offset = 0
	} else {
		offset = min(offset, column-area+1)
	}
	end, n := column, area
	if offset > 0 {
		end, n = column-offset, area-1
	}
	start := max(0, end-n)
	rows = append(rows, s.history.slice(w, first+start, first+min(end, above))...)
	if end > above {
		rows = append(rows, formRows[max(0, start-above):end-above]...)
	}
	if offset > 0 {
		rows = append(rows, ansi.Truncate(fmt.Sprintf("── %d rows below · PgDn or wheel to return ──", offset), w, ""))
	}
	return strings.Join(rows, "\n"), area, offset
}
