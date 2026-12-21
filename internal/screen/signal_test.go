package screen_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/turiya-fps/cryptosis/internal/ptytest"
	"github.com/turiya-fps/cryptosis/internal/screen"
)

// childEnv names the scenario a re-executed test binary runs instead of the
// tests: a signal's default action ends the process, so signal paths are
// checked in a child process.
const childEnv = "CRYPTOSIS_SCREEN_TEST_CHILD"

func TestMain(m *testing.M) {
	if scenario := os.Getenv(childEnv); scenario != "" {
		os.Exit(runChild(scenario))
	}
	os.Exit(m.Run())
}

// runChild runs a session that the parent ends with a signal. It writes
// markers through the Screen so they keep their order with its sequences,
// and returns only if the signal failed to end the process.
func runChild(scenario string) int {
	if scenario == "ignored" {
		// As when started under `trap '' INT TERM HUP`.
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	}
	s := screen.New(os.Stdout, os.Stdin, func() {
		fmt.Fprint(os.Stdout, "onExit\n") // the Screen's lock is held here, so not through s
	})
	onAlt := scenario != "viewer on the normal screen"
	err := s.Session(onAlt, func() error {
		switch scenario {
		case "viewer", "viewer on the normal screen":
			return s.Private(func(w io.Writer) error {
				fmt.Fprint(w, "secret\n")
				fmt.Fprint(w, "ready\n")
				_, err := io.Copy(io.Discard, os.Stdin) // waits for Enter until the signal ends the process
				return err
			})
		case "idle", "ignored":
			fmt.Fprint(s, "ready\n")
			_, err := io.Copy(io.Discard, os.Stdin) // stdin stays open until the signal ends the process
			return err
		case "form":
			err := s.Foreground(context.Background(), func(ctx context.Context) error {
				fmt.Fprint(s, "ready\n")
				<-ctx.Done()
				fmt.Fprint(s, "cancelled\n")
				return ctx.Err()
			})
			fmt.Fprintf(s, "unwound: %v\n", err)
			return s.Foreground(context.Background(), func(context.Context) error {
				fmt.Fprint(s, "next operation ran\n")
				return nil
			})
		case "command then foreground", "command then return":
			// Stands in for the gpg forwarder, which handles SIGINT during a
			// gpg run.
			interrupts := make(chan os.Signal, 1)
			signal.Notify(interrupts, os.Interrupt)
			err := s.ForegroundCommand(context.Background(), func(ctx context.Context) error {
				fmt.Fprint(s, "ready\n")
				<-interrupts
				fmt.Fprint(s, "interrupt handled\n")
				<-ctx.Done()
				fmt.Fprint(s, "cancelled\n")
				return ctx.Err()
			})
			// The caller unwinds as from any failed operation, so its cleanup runs.
			fmt.Fprintf(s, "unwound: %v\n", err)
			if scenario == "command then return" {
				return nil
			}
			return s.Foreground(context.Background(), func(context.Context) error {
				fmt.Fprint(s, "next operation ran\n")
				return nil
			})
		default:
			return fmt.Errorf("unknown scenario %q", scenario)
		}
	})
	if scenario == "ignored" {
		fmt.Fprintf(os.Stdout, "session ended: %v\n", err)
		return 0
	}
	fmt.Fprintf(os.Stderr, "session returned instead of exiting by signal: %v\n", err)
	return 3
}

func TestSignalWithNothingInForegroundLeavesAndExits(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			c := startChild(t, "idle")
			c.waitFor(t, "ready\n")

			c.signal(t, sig)

			c.wantExitBySignal(t, sig, enter+"ready\n"+"onExit\n"+leave)
		})
	}
}

// A signal while private text is shown clears it on the way out, whichever
// screen the session is on: in accessible mode Private shows it on the
// alternate screen, which the session itself is not on.
func TestSignalDuringPrivateClearsIt(t *testing.T) {
	tests := map[string]string{
		"viewer":                      enter + clearSeq + "secret\n" + "ready\n" + "onExit\n" + leave,
		"viewer on the normal screen": enter + "secret\n" + "ready\n" + "onExit\n" + leave,
	}
	for scenario, want := range tests {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
			t.Run(scenario+"/"+sig.String(), func(t *testing.T) {
				c := startChild(t, scenario)
				c.waitFor(t, "ready\n")

				c.signal(t, sig)

				c.wantExitBySignal(t, sig, want)
			})
		}
	}
}

// A signal exit puts back the terminal's mode, as every other way out does.
func TestSignalRestoresTerminalMode(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			pty := ptytest.Open(t)
			original := pty.Mode()
			c := startChildOn(t, "idle", pty.TTY)
			c.waitFor(t, "ready\n")
			if pty.Mode().Lflag&unix.ECHO != 0 {
				t.Error("echo on during the session; want off")
			}

			c.signal(t, sig)

			c.wantExitBySignal(t, sig, enter+"ready\n"+"onExit\n"+leave)
			if got := pty.Mode(); got != original {
				t.Errorf("mode after the signal exit = %+v, want %+v", got, original)
			}
		})
	}
}

// A signal the session was started with ignored stays ignored.
func TestIgnoredSignalsStayIgnored(t *testing.T) {
	c := startChild(t, "ignored")
	c.waitFor(t, "ready\n")

	c.signal(t, syscall.SIGTERM) // discarded by the kernel when ignored
	c.closeStdin(t)              // ends the session normally

	c.wantExit(t, enter+"ready\n"+leave+"session ended: <nil>\n")
}

// A form handles no signal itself: each exit signal cancels it, and the
// session exits once the caller has unwound, at the next foreground operation.
func TestSignalDuringForegroundCancelsThenExits(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			c := startChild(t, "form")
			c.waitFor(t, "ready\n")

			c.signal(t, sig)

			c.wantExitBySignal(t, sig, enter+"ready\n"+"cancelled\n"+"unwound: context canceled\n"+"onExit\n"+leave)
		})
	}
}

// During a command SIGINT is the command's to handle; SIGTERM and SIGHUP
// cancel it, and the session exits once the caller has unwound: at the next
// foreground operation, or when the session ends.
func TestSignalDuringForegroundCommandCancelsThenExits(t *testing.T) {
	for _, next := range []string{"command then foreground", "command then return"} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
			t.Run(next+"/"+sig.String(), func(t *testing.T) {
				c := startChild(t, next)
				c.waitFor(t, "ready\n")

				// os/signal hands a signal to every subscriber in one pass, so once
				// the child reports the interrupt handled, the Screen holds it too,
				// ahead of the signal sent next.
				c.signal(t, syscall.SIGINT)
				c.waitFor(t, "interrupt handled\n")
				c.signal(t, sig)

				c.wantExitBySignal(t, sig, enter+"ready\n"+"interrupt handled\n"+"cancelled\n"+
					"unwound: context canceled\n"+"onExit\n"+leave)
			})
		}
	}
}

// child is a re-executed test binary running one scenario.
type child struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr bytes.Buffer
	output strings.Builder // stdout read so far
}

func startChild(t *testing.T, scenario string) *child {
	t.Helper()
	return startChildOn(t, scenario, nil)
}

// startChildOn starts a child whose stdin is tty, or a pipe when tty is nil.
func startChildOn(t *testing.T, scenario string, tty *os.File) *child {
	t.Helper()
	c := &child{}
	// A safety net, not a wait: a hung child is killed, so the test fails
	// with its output instead of hanging.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	c.cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	c.cmd.Env = append(os.Environ(), childEnv+"="+scenario)
	c.cmd.Stderr = &c.stderr
	if tty != nil {
		c.cmd.Stdin = tty
	} else {
		stdin, err := c.cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		c.stdin = stdin
		t.Cleanup(func() { _ = stdin.Close() }) // lets a hung child see EOF; a second Close is harmless
	}
	stdout, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.stdout = bufio.NewReader(stdout)
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return c
}

// waitFor reads the child's output until it ends with marker.
func (c *child) waitFor(t *testing.T, marker string) {
	t.Helper()
	for !strings.HasSuffix(c.output.String(), marker) {
		line, err := c.stdout.ReadString('\n')
		c.output.WriteString(line)
		if err != nil {
			t.Fatalf("child output ended before %q: %v\noutput: %q\nstderr: %s", marker, err, c.output.String(), c.stderr.String())
		}
	}
}

func (c *child) signal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := c.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
}

func (c *child) closeStdin(t *testing.T) {
	t.Helper()
	if err := c.stdin.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantExit reads the rest of the output and checks that the child wrote
// exactly want and exited normally with status 0.
func (c *child) wantExit(t *testing.T, want string) {
	t.Helper()
	waitErr := c.finish(t)

	if got := c.output.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if waitErr != nil {
		t.Errorf("child exit = %v, want status 0 (stderr: %s)", waitErr, c.stderr.String())
	}
}

// finish reads the rest of the output and waits for the child to exit.
func (c *child) finish(t *testing.T) error {
	t.Helper()
	rest, err := io.ReadAll(c.stdout)
	if err != nil {
		t.Fatal(err)
	}
	c.output.Write(rest)
	return c.cmd.Wait()
}

// wantExitBySignal reads the rest of the output and checks that the child
// wrote exactly want and was ended by sig.
func (c *child) wantExitBySignal(t *testing.T, sig syscall.Signal, want string) {
	t.Helper()
	waitErr := c.finish(t)

	if got := c.output.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); !ok {
		t.Fatalf("child exit = %v, want ended by %v (stderr: %s)", waitErr, sig, c.stderr.String())
	} else if status := exitErr.Sys().(syscall.WaitStatus); !status.Signaled() || status.Signal() != sig {
		t.Errorf("child exit status = %v, want ended by %v (stderr: %s)", waitErr, sig, c.stderr.String())
	}
}
