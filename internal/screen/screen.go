// Package screen keeps one cryptosis session's output on the terminal's
// alternate screen and takes it off again on every way out, so nothing of
// the session (banner, key lists, gpg output) stays in the terminal or its
// scrollback once cryptosis exits. On the alternate screen the terminal does
// not echo typing: forms read keys in raw mode, and nothing else should show.
//
// The session's output is also kept in memory, for the session only, to
// draw it again after something clears the screen. Private output, such as
// decrypted text, is never kept.
package screen

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/charmbracelet/x/ansi"

	"github.com/turiya-fps/cryptosis/internal/terminal"
)

const (
	clearSeq = "\x1b[H\x1b[2J"
	// enterSeq switches to the alternate screen and clears it: some
	// terminals keep its old content.
	enterSeq = "\x1b[?1049h" + clearSeq
	// leaveSeq clears the alternate screen before switching back, so the
	// terminal does not keep the session's last screen in memory.
	leaveSeq = clearSeq + "\x1b[?1049l"

	// headerRows are pinned at the top of the window, above the scroll
	// region.
	headerRows = 7
	// minPinnedRows is the shortest window that pins the header: room for
	// it, a menu of 9 rows and 4 rows of history.
	minPinnedRows = headerRows + 9 + 4
	// resetRegionSeq lets the whole window scroll again. It moves the
	// cursor home.
	resetRegionSeq = "\x1b[r"
	// unpinSeq also turns off the mouse modes a form turns on, in case one
	// was left on.
	unpinSeq = resetRegionSeq + ansi.ResetModeMouseButtonEvent + ansi.ResetModeMouseAnyEvent + ansi.ResetModeMouseExtSgr
)

// Screen owns the terminal's alternate screen for one session. Safe for
// concurrent use.
type Screen struct {
	mu     sync.Mutex // guards the fields below and every write to out
	out    io.Writer
	in     *os.File // the terminal typing comes from; nil when there is none
	onExit func()
	active bool // on the alternate screen
	// private: Private is showing its output on the alternate screen, for
	// a session on the normal screen.
	private bool
	// restoreIn puts back in's mode; set while on the alternate screen.
	restoreIn func()
	// cancel is set while a foreground operation runs.
	cancel context.CancelFunc
	// ownsInterrupt: the running operation handles SIGINT itself.
	ownsInterrupt bool
	// pending is a SIGTERM or SIGHUP received during a foreground operation:
	// the session exits by it once the caller has unwound.
	pending os.Signal
	history history  // every write's output
	header  []string // pinned once the history outgrows the window
	// pinned: the header is drawn and the scroll region below it is set.
	pinned bool
}

// New returns a Screen writing to out, the terminal, whose typing comes
// from in. On the alternate screen in does not echo; leaving puts back its
// mode and discards what was typed but not read. in may be nil, and onExit,
// which may also be nil, runs before the session exits on a signal.
func New(out io.Writer, in *os.File, onExit func()) *Screen {
	return &Screen{out: out, in: in, onExit: onExit}
}

// Session runs fn, the whole interactive session, on the alternate screen
// when onAlt is true, and leaves it however fn ends. On a panic it leaves
// before the panic unwinds further, so the trace prints on the normal
// screen. It returns fn's error, for the caller to print after leaving.
//
// While fn runs, SIGINT, SIGTERM and SIGHUP make the session leave the
// alternate screen and exit with the signal's usual status; see Foreground
// for signals during a form or gpg run.
func (s *Screen) Session(onAlt bool, fn func() error) error {
	if onAlt {
		s.Enter()
	}
	stop := s.watchSignals()
	defer stop()
	defer s.Leave() // before stop: a signal after leaving still exits by it
	err := fn()
	s.exitIfPending()
	return err
}

// Foreground runs fn, such as a form, which must finish before the session
// exits. An exit signal meanwhile cancels fn's context instead of exiting
// at once, so the caller unwinds and its cleanup runs (an aborted temp file
// must not stay on disk, nor a form leave the terminal in raw mode). The
// session then exits by that signal at the next foreground operation, or
// when Session returns. Not to be nested.
func (s *Screen) Foreground(ctx context.Context, fn func(context.Context) error) error {
	return s.foreground(ctx, false, fn)
}

// ForegroundCommand is Foreground for a command that handles SIGINT itself,
// such as a gpg run, whose forwarder cancels the pinentry: SIGINT is left
// to it, and only SIGTERM and SIGHUP cancel fn.
func (s *Screen) ForegroundCommand(ctx context.Context, fn func(context.Context) error) error {
	return s.foreground(ctx, true, fn)
}

func (s *Screen) foreground(ctx context.Context, ownsInterrupt bool, fn func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	if s.pending != nil {
		s.exitLocked(s.pending)
	}
	if s.cancel != nil {
		s.mu.Unlock()
		panic("screen: nested Foreground")
	}
	s.cancel, s.ownsInterrupt = cancel, ownsInterrupt
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.cancel, s.ownsInterrupt = nil, false
		s.mu.Unlock()
	}()
	return fn(ctx)
}

// watchSignals handles the exit signals until stop is called. A signal the
// session was started with ignored stays ignored: the user chose that.
func (s *Screen) watchSignals() (stop func()) {
	var watched []os.Signal
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			watched = append(watched, sig)
		}
	}
	signals := make(chan os.Signal, len(watched))
	if len(watched) > 0 { // Notify with no signals would relay every signal
		signal.Notify(signals, watched...)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			case sig := <-signals:
				s.handle(sig)
			}
		}
	})
	return func() {
		signal.Stop(signals)
		close(done)
		wg.Wait()
	}
}

func (s *Screen) handle(sig os.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel == nil {
		s.exitLocked(sig)
	}
	// A repeated signal changes nothing: the operation is already cancelled.
	if (sig == syscall.SIGINT && s.ownsInterrupt) || s.pending != nil {
		return
	}
	s.pending = sig
	s.cancel()
}

func (s *Screen) exitIfPending() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil {
		s.exitLocked(s.pending)
	}
}

// exitLocked ends the process with sig after onExit and leaving the
// alternate screen. It keeps the lock, so no session output can follow, and
// never returns.
func (s *Screen) exitLocked(sig os.Signal) {
	if s.onExit != nil {
		s.onExit()
	}
	s.leaveLocked()
	// Re-raise with the default action, so the process ends with the
	// signal's usual status (130, 143, 129 in a shell).
	signal.Reset(sig)
	_ = syscall.Kill(os.Getpid(), sig.(syscall.Signal)) // to ourselves: cannot fail
	// The signal is not always delivered to this thread before Kill
	// returns; wait for it. The runtime's signal loop stays alive, so this
	// is not seen as a deadlock.
	select {}
}

// Write writes session output, in turn with the screen's own sequences,
// and keeps it, to draw it again after something clears the screen. Tabs
// are written as spaces, so the output wraps as kept.
func (s *Screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := io.WriteString(s.out, s.history.add(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Enter switches to the alternate screen, unless already on it, and draws
// the session's output so far.
func (s *Screen) Enter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		return
	}
	s.write(enterSeq)
	s.redrawLocked()
	s.restoreIn = terminal.Quiet(s.in)
	s.active = true
}

// Leave switches back to the normal screen, unless not on the alternate one.
func (s *Screen) Leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leaveLocked()
}

func (s *Screen) leaveLocked() {
	if s.private {
		s.write(leaveSeq)
		s.private = false
	}
	if !s.active {
		return
	}
	if s.pinned { // a scroll region outlives the alternate screen
		s.write(unpinSeq)
		s.pinned = false
	}
	s.write(leaveSeq)
	s.restoreIn()
	s.restoreIn = nil
	s.active = false
}

// Reenter switches to the alternate screen again after something else left
// it behind the session's back, such as a curses pinentry closing, and draws
// the session's output again. It does nothing when the session is not on
// the alternate screen.
func (s *Screen) Reenter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		s.write(enterSeq)
		s.redrawLocked()
	}
}

// redrawLocked draws as much of the session's output as fits on the
// cleared screen, ending where the cursor was. Once the output outgrows the
// window, the header is pinned above it, and the rest of the window is a
// scroll region, which later output scrolls. Without a window size, from a
// terminal for in, it draws nothing.
func (s *Screen) redrawLocked() {
	w, h, ok := terminal.Size(s.in)
	if !ok {
		return
	}
	if !s.pinsLocked(w, h) {
		if s.pinned {
			s.write(resetRegionSeq)
			s.pinned = false
		}
		s.write(strings.Join(s.history.tail(w, h), "\r\n"))
		return
	}
	s.write(ansi.SetTopBottomMargins(headerRows+1, h) + // moves the cursor home
		strings.Join(s.headerLocked(w), "\r\n") + "\r\n" +
		strings.Join(s.history.tail(w, h-headerRows), "\r\n"))
	s.pinned = true
}

// pinsLocked reports whether a w×h window pins the header: once the
// history outgrows it and the output after the mark no longer fits below
// the header, if the window is tall enough. Pinned any sooner, the header
// would show above the marked output it stands for.
func (s *Screen) pinsLocked(w, h int) bool {
	if len(s.header) == 0 || h < minPinnedRows {
		return false
	}
	total := s.history.count(w)
	return total > h && total-s.history.markedCount(w) > h-headerRows
}

// headerLocked returns the header's rows cut at width w: a wrapped row
// would push the rows below it down.
func (s *Screen) headerLocked(w int) []string {
	rows := make([]string, len(s.header))
	for i, row := range s.header {
		rows[i] = ansi.Truncate(row, w, "")
	}
	return rows
}

// clearAreaLocked clears the area below the pinned header, or the whole
// screen when nothing is pinned, and moves the cursor to its top.
func (s *Screen) clearAreaLocked() {
	if s.pinned {
		s.write(ansi.CursorPosition(1, headerRows+1) + ansi.EraseScreenBelow)
		return
	}
	s.write(clearSeq)
}

// Pin sets the header kept at the top of the window, and marks the output
// so far, such as a banner, as what the header stands for: while pinned, it
// is not drawn below the header. The header is pinned once the output after
// the mark no longer fits below it, from the next time the screen is drawn
// again. It has 7 rows: more are cut, and fewer are followed by blank rows.
func (s *Screen) Pin(header []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.header = make([]string, headerRows)
	copy(s.header, header)
	s.history.mark()
}

// Active reports whether the session is on the alternate screen.
func (s *Screen) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// write sends a control sequence. A failed write leaves nothing to undo: the
// terminal is gone or not one.
func (s *Screen) write(seq string) {
	_, _ = io.WriteString(s.out, seq) // see above: nothing useful to do with the error
}

// Private shows output that must not be kept, such as decrypted text: fn
// writes it to w on a cleared screen, below the header when one is pinned,
// and once fn returns the screen is cleared and the session's output drawn
// again. On the normal screen (accessible mode), whose scrollback would keep
// it, fn writes on the alternate screen, which is cleared and left once fn
// returns, or when the session exits meanwhile. Nothing written to w is
// kept. The screen is not locked while fn runs, so fn may wait for the
// user. It returns fn's error.
func (s *Screen) Private(fn func(w io.Writer) error) error {
	s.mu.Lock()
	onAlt := s.active
	if onAlt {
		s.clearAreaLocked()
	} else {
		s.write(enterSeq)
		s.private = true // so an exit meanwhile leaves it too
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if onAlt {
			s.write(clearSeq)
			s.redrawLocked()
		} else {
			s.leaveLocked()
		}
	}()
	return fn(privateWriter{s})
}

// privateWriter writes to the terminal, in turn with the screen's own
// sequences, and keeps nothing.
type privateWriter struct{ s *Screen }

func (w privateWriter) Write(p []byte) (int, error) {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	return w.s.out.Write(p)
}
