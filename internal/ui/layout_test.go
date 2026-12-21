package ui

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

func TestPrintHeading(t *testing.T) {
	tests := map[string]struct {
		title string
		want  string
	}{
		"short title": {"Keys", "\n── Keys " + strings.Repeat("─", headingWidth-8) + "\n\n"},
		"long title":  {strings.Repeat("x", 70), "\n── " + strings.Repeat("x", 70) + " ──\n\n"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := &App{out: &out}

			app.printHeading(tc.title)

			if got := out.String(); got != tc.want {
				t.Errorf("printHeading = %q, want %q", got, tc.want)
			}
		})
	}
	var out bytes.Buffer
	(&App{out: &out}).printHeading("gpg & post-quantum")
	if got := utf8.RuneCountInString(strings.TrimSpace(out.String())); got != headingWidth {
		t.Errorf("heading is %d runes wide, want %d", got, headingWidth)
	}
}

func TestPrintGPGOutput(t *testing.T) {
	tests := map[string]struct {
		text string
		want string
	}{
		"lines are indented and framed": {"gpg (GnuPG) 2.5.24\nlibgcrypt 1.11.2\n", "\n  gpg (GnuPG) 2.5.24\n  libgcrypt 1.11.2\n\n"},
		"blank lines stay blank":        {"one\n\ntwo", "\n  one\n\n  two\n\n"},
		"control characters removed":    {"bad \x1b[2J line\n", "\n  bad [2J line\n\n"},
		"nothing to show":               {"\n", ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := &App{out: &out}

			app.printGPGOutput(tc.text)

			if got := out.String(); got != tc.want {
				t.Errorf("printGPGOutput = %q, want %q", got, tc.want)
			}
		})
	}
}

// Spacing between steps is one blank line, however many spacing helpers
// meet, and text the app writes itself is passed through unchanged.
func TestBlankLineNeverDoubles(t *testing.T) {
	tests := map[string]struct {
		steps func(app *App)
		want  string
	}{
		"after a line": {
			steps: func(app *App) { fmt.Fprint(app.out, "one\n"); app.blankLine() },
			want:  "one\n\n",
		},
		"mid-line": {
			steps: func(app *App) { fmt.Fprint(app.out, "one"); app.blankLine() },
			want:  "one\n\n",
		},
		"already after a blank line": {
			steps: func(app *App) { fmt.Fprint(app.out, "one\n\n"); app.blankLine(); app.blankLine() },
			want:  "one\n\n",
		},
		"heading after gpg output": {
			steps: func(app *App) { app.printGPGOutput("out\n"); app.printHeading("Next"); fmt.Fprint(app.out, "x\n") },
			want:  "\n  out\n\n── Next " + strings.Repeat("─", headingWidth-8) + "\n\nx\n",
		},
		"own blank lines kept": {
			steps: func(app *App) { fmt.Fprint(app.out, "a\n\n\n\nb\n") },
			want:  "a\n\n\n\nb\n",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := New(Startup{}, &out)

			tc.steps(app)

			if got := out.String(); got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

// A form erases itself and leaves the cursor on the row it started on,
// below the blank line newForm left, so the next step adds no blank line of
// its own. An accessible form prints itself and ends after a blank line.
func TestOneBlankLineAfterForm(t *testing.T) {
	tests := map[string]struct {
		accessible bool
	}{
		"form":            {accessible: false},
		"accessible form": {accessible: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := New(Startup{}, &out)
			app.Config.AccessibleMode = tc.accessible
			fmt.Fprint(app.out, "one\n")

			runEmptyForm(t, app)
			app.blankLine()
			fmt.Fprint(app.out, "two\n")

			if got, want := out.String(), "one\n\ntwo\n"; got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
		})
	}
}

// runEmptyForm runs a form with no groups: huh returns at once, leaving the
// output as a form that erased itself does.
func runEmptyForm(t *testing.T, app *App) {
	t.Helper()
	if err := app.newForm().Run(); err != nil {
		t.Fatal(err)
	}
}

// An action's heading prints with the action's first output, so leaving an
// action before any output leaves no heading behind.
func TestHeadingWaitsForOutput(t *testing.T) {
	tests := map[string]struct {
		steps func(t *testing.T, app *App)
		want  string
	}{
		"no output": {
			steps: func(_ *testing.T, app *App) { fmt.Fprint(app.out, "one\n"); app.printHeading("Encrypt") },
			want:  "one\n",
		},
		"output": {
			steps: func(_ *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
				fmt.Fprint(app.out, "two\n")
			},
			want: "one\n\n" + rule("Encrypt") + "\n\ntwo\n",
		},
		"a later heading replaces it": {
			steps: func(_ *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
				app.printHeading("Decrypt")
				fmt.Fprint(app.out, "two\n")
			},
			want: "one\n\n" + rule("Decrypt") + "\n\ntwo\n",
		},
		"a blank line": {
			steps: func(_ *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
				app.blankLine()
			},
			want: "one\n\n",
		},
		"a form": {
			steps: func(t *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n\n")
				app.printHeading("Encrypt")
				runEmptyForm(t, app)
			},
			want: "one\n\n",
		},
		"output after a form": {
			steps: func(t *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
				runEmptyForm(t, app)
				app.blankLine()
				fmt.Fprint(app.out, "two\n")
			},
			want: "one\n\n" + rule("Encrypt") + "\n\ntwo\n",
		},
		// Run drops it after each action, so it never heads the next one's output.
		"dropped": {
			steps: func(_ *testing.T, app *App) {
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
				app.dropHeading()
				fmt.Fprint(app.out, "Saved.\n")
			},
			want: "one\nSaved.\n",
		},
		// Accessible forms stay on screen, so the heading goes above them.
		"accessible mode": {
			steps: func(_ *testing.T, app *App) {
				app.Config.AccessibleMode = true
				fmt.Fprint(app.out, "one\n")
				app.printHeading("Encrypt")
			},
			want: "one\n\n" + rule("Encrypt") + "\n\n",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := New(Startup{}, &out)

			tc.steps(t, app)

			if got := out.String(); got != tc.want {
				t.Errorf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

// Declining at "Run this command?" keeps the heading: the preview is the
// action's output. confirmAndRun's confirm reads the terminal, so its steps
// are taken here one by one.
func TestDeclinedCommandKeepsHeading(t *testing.T) {
	var out bytes.Buffer
	app := New(Startup{Runner: fakeGPG24(t)}, &out) // Preview never runs it
	cmd := gpg.VersionCommand()
	fmt.Fprint(app.out, "one\n")

	app.printHeading("Decrypt")
	runEmptyForm(t, app) // choosing the input
	app.printPreview(cmd)
	runEmptyForm(t, app) // "Run this command?": No
	fmt.Fprintln(app.out, "Cancelled.")

	want := "one\n\n" + rule("Decrypt") + "\n\n" + cmd.Label() + "\n\n  " + app.Runner.Preview(cmd) + "\n\nCancelled.\n"
	if got := out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

// rule is the heading printHeading prints for title.
func rule(title string) string {
	return "── " + title + " " + strings.Repeat("─", headingWidth-utf8.RuneCountInString(title)-4)
}

// The title art opens the session, except in accessible mode, where a
// screen reader would read it out character by character.
func TestPrintBannerTitleArt(t *testing.T) {
	tests := map[string]struct {
		accessible bool
		wantArt    bool
	}{
		"standard mode":   {accessible: false, wantArt: true},
		"accessible mode": {accessible: true, wantArt: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			app := New(Startup{AppVersion: "dev"}, &out)
			app.Config.AccessibleMode = tc.accessible

			app.printBanner()

			got := out.String()
			if hasArt := strings.HasPrefix(got, titleArt); hasArt != tc.wantArt {
				t.Errorf("starts with the title art = %v, want %v:\n%s", hasArt, tc.wantArt, got)
			}
			if !strings.Contains(got, "cryptosis dev\n") {
				t.Errorf("version line missing:\n%s", got)
			}
		})
	}
}
