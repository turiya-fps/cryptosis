// Package screen keeps one cryptosis session's output on the terminal's
// alternate screen and takes it off again on every way out, so nothing of
// the session (banner, key lists, gpg output) stays in the terminal or its
// scrollback once cryptosis exits. On the alternate screen the terminal does
// not echo typing: forms read keys in raw mode, and nothing else should show.
package screen

import (
	"context"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/turiya-fps/cryptosis/internal/terminal"
)

const (
	// enterSeq switches to the alternate screen and clears it: some
	// terminals keep its old content.
	enterSeq = "\x1b[?1049h\x1b[H\x1b[2J"
	// leaveSeq clears the alternate screen before switching back, so the
	// terminal does not keep the session's last screen in memory.
	leaveSeq = "\x1b[H\x1b[2J\x1b[?1049l"
)

// Screen owns the terminal's alternate screen for one session. Safe for
// concurrent use.
type Screen struct {
	mu     sync.Mutex // guards the fields below and every write to out
	out    io.Writer
	in     *os.File // the terminal typing comes from; nil when there is none
	onExit func()
	active bool // on the alternate screen
	// restoreIn puts back in's mode; set while on the alternate screen.
	restoreIn func()
	// cancel is set while a foreground operation runs.
	cancel context.CancelFunc
	// ownsInterrupt: the running operation handles SIGINT itself.
	ownsInterrupt bool
	// pending is a SIGTERM or SIGHUP received during a foreground operation:
	// the session exits by it once the caller has unwound.
	pending os.Signal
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

// Write writes session output, in turn with the screen's own sequences.
func (s *Screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

// Enter switches to the alternate screen, unless already on it.
func (s *Screen) Enter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		return
	}
	s.write(enterSeq)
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
	if !s.active {
		return
	}
	s.write(leaveSeq)
	s.restoreIn()
	s.restoreIn = nil
	s.active = false
}

// Reenter switches to the alternate screen again after something else left
// it behind the session's back, such as a curses pinentry closing. It does
// nothing when the session is not on the alternate screen.
func (s *Screen) Reenter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		s.write(enterSeq)
	}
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
