package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/gpg"
	"github.com/turiya-fps/cryptosis/internal/gpgtest"
)

var (
	pqTestCreated = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pqTestExpires = time.Date(2028, 12, 1, 10, 0, 0, 0, time.UTC)
)

func pqTestKey(subkeys ...gpg.KeyMaterial) gpg.Key {
	key := gpg.Key{KeyMaterial: gpg.KeyMaterial{
		Fingerprint: strings.Repeat("A", 40),
		Created:     pqTestCreated,
		Expires:     pqTestExpires,
	}}
	return withSubkeys(key, subkeys...)
}

// keyCreatedAt is a key whose primary was created at created, with subkeys.
func keyCreatedAt(created time.Time, subkeys ...gpg.KeyMaterial) gpg.Key {
	return withSubkeys(gpg.Key{KeyMaterial: gpg.KeyMaterial{Created: created}}, subkeys...)
}

func cv25519Subkey(fill rune, created time.Time) gpg.KeyMaterial {
	return gpg.KeyMaterial{
		Fingerprint:  strings.Repeat(string(fill), 40),
		Algo:         18,
		Created:      created,
		Capabilities: "e",
	}
}

func TestSecretExportWarningFor(t *testing.T) {
	cases := []struct {
		name   string
		key    gpg.Key
		wantPQ bool
	}{
		{"classical key", pqTestKey(cv25519Subkey('B', pqTestCreated)), false},
		{"key with Kyber subkey", pqTestKey(cv25519Subkey('B', pqTestCreated), kyberSubkey('C', "u", pqTestCreated)), true},
		{"Kyber subkey gpg 2.4 can't check", pqTestKey(kyberSubkey('C', "i", pqTestCreated)), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := secretExportWarningFor(c.key)
			if !strings.HasPrefix(got, secretExportWarning) {
				t.Errorf("got %q, want it to start with the base warning", got)
			}
			if hasPQ := strings.Contains(got, "2.5.14"); hasPQ != c.wantPQ {
				t.Errorf("post-quantum line present = %v, want %v:\n%s", hasPQ, c.wantPQ, got)
			}
		})
	}
}

func TestPostQuantumSubkeyFprs(t *testing.T) {
	cases := []struct {
		name string
		key  gpg.Key
		want []string
	}{
		{"none", pqTestKey(cv25519Subkey('B', pqTestCreated)), nil},
		{
			// gpg 2.2 can't import any v5 packet, so expired, revoked and
			// unchecked Kyber subkeys are dropped too.
			"every Kyber subkey, whatever its state",
			pqTestKey(cv25519Subkey('B', pqTestCreated), kyberSubkey('C', "u", pqTestCreated), kyberSubkey('D', "r", pqTestCreated), kyberSubkey('E', "i", pqTestCreated)),
			[]string{strings.Repeat("C", 64), strings.Repeat("D", 64), strings.Repeat("E", 64)},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := postQuantumSubkeyFprs(c.key); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestKyberSubkeyExpiry(t *testing.T) {
	cases := []struct {
		name         string
		key          gpg.Key
		matchPrimary bool
		want         string
	}{
		{"setting on: the primary's expiry as an ISO timestamp", pqTestKey(), true, "20281201T100000"},
		{"setting off", pqTestKey(), false, "never"},
		{"primary doesn't expire", gpg.Key{KeyMaterial: gpg.KeyMaterial{Created: pqTestCreated}}, true, "never"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := kyberSubkeyExpiry(c.key, c.matchPrimary); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The Kyber subkey must be strictly newer than every existing subkey, since
// gpg 2.5 picks the newest encryption subkey and cv25519 wins a tie (F2).
func TestWaitPastNewestSubkey(t *testing.T) {
	cases := []struct {
		name     string
		offset   time.Duration // into the second when the wait starts
		wantWait time.Duration
	}{
		{"start of a second", 0, time.Second},
		{"middle of a second", 400 * time.Millisecond, 600 * time.Millisecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The bubble's clock starts on a whole second.
				time.Sleep(c.offset)
				start := time.Now()
				newest := start.Truncate(time.Second)
				older := cv25519Subkey('B', newest.Add(-time.Second))
				key := keyCreatedAt(start.Add(-time.Hour), older, cv25519Subkey('C', newest))

				if err := waitPastNewestSubkey(t.Context(), key); err != nil {
					t.Fatal(err)
				}

				if got := time.Now(); got.Unix() <= newest.Unix() {
					t.Errorf("returned at %v, still in the newest subkey's second %v", got, newest)
				}
				if waited := time.Since(start); waited != c.wantWait {
					t.Errorf("waited %v, want %v", waited, c.wantWait)
				}
			})
		})
	}
}

func TestWaitPastNewestSubkeyReturnsAtOnceForOldKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if err := waitPastNewestSubkey(t.Context(), keyCreatedAt(start.Add(-time.Hour), cv25519Subkey('B', start.Add(-time.Hour)))); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("waited %v, want no wait", waited)
		}
	})
}

func TestWaitPastNewestSubkeyHonoursCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		key := keyCreatedAt(time.Now().Truncate(time.Second))
		if err := waitPastNewestSubkey(ctx, key); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

// runWithoutConfirm runs a keyring-changing command as confirmMutation does,
// minus the confirm prompt.
func runWithoutConfirm(app *App) runFunc {
	return func(ctx context.Context, cmd gpg.Command) (bool, error) {
		result, err := app.Runner.Run(ctx, cmd)
		app.invalidateKeyring()
		if err != nil {
			return true, err
		}
		if result.ExitCode != 0 {
			return true, fmt.Errorf("%s: exit %d: %s", cmd.Label(), result.ExitCode, result.Stderr)
		}
		return true, nil
	}
}

// newKeyThroughRunner generates a key the way the New key flow does, through
// the app's runner, and returns its fingerprint.
func newKeyThroughRunner(t *testing.T, app *App, expiry string) string {
	t.Helper()
	result, err := app.Runner.Run(t.Context(), gpg.QuickGenerateKeyCommand("New <new@example.org>", "future-default", expiry))
	if err != nil {
		t.Fatal(err)
	}
	fpr, created := gpg.PrimaryFingerprint(result.Status)
	if result.ExitCode != 0 || !created {
		t.Fatalf("generate key: exit %d: %s", result.ExitCode, result.Stderr)
	}
	return fpr
}

func probedTestApp(t *testing.T) (*App, *bytes.Buffer) {
	t.Helper()
	app, out, _ := newTestApp(t)
	info, err := app.Runner.Probe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	app.GPG = info
	return app, out
}

func findKey(t *testing.T, app *App, fpr string) gpg.Key {
	t.Helper()
	ring, err := app.loadKeyring(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key, found := ring.find(fpr)
	if !found {
		t.Fatalf("key %s not in keyring", fpr)
	}
	return key
}

func TestFinishNewKeyAddsNewestKyberSubkey(t *testing.T) {
	app, _ := probedTestApp(t)
	if !app.GPG.Capabilities.PostQuantum {
		t.Skipf("gpg %s cannot encrypt post-quantum", app.GPG.Version)
	}
	app.Config.SubkeyExpiryMatchesPrimary = true
	fpr := newKeyThroughRunner(t, app, "2y")

	if err := app.finishNewKey(t.Context(), fpr, "2y", runWithoutConfirm(app)); err != nil {
		t.Fatal(err)
	}

	key := findKey(t, app, fpr)
	kyber := postQuantumSubkeyFprs(key)
	if len(kyber) != 1 {
		t.Fatalf("Kyber subkeys = %v, want one", kyber)
	}
	for _, sub := range key.Subkeys {
		if sub.IsPostQuantum() {
			if !sub.Expires.Equal(key.Expires) {
				t.Errorf("Kyber subkey expires %v, want the primary's %v", sub.Expires, key.Expires)
			}
			continue
		}
		pq, ok := key.PostQuantumSubkey(time.Now())
		if !ok {
			t.Fatalf("no usable Kyber subkey in %+v", key.Subkeys)
		}
		if pq.Created.Unix() <= sub.Created.Unix() {
			t.Errorf("Kyber subkey created %v, not after %s subkey %v", pq.Created, sub.AlgoName(), sub.Created)
		}
		if drift := sub.Expires.Sub(key.Expires).Abs(); sub.Expires.IsZero() || drift > time.Minute {
			t.Errorf("%s subkey expires %v, want about the primary's %v", sub.AlgoName(), sub.Expires, key.Expires)
		}
	}
}

func TestFinishNewKeyAddsNoKyberSubkeyWithoutPQGPG(t *testing.T) {
	app, out := probedTestApp(t)
	app.GPG.Capabilities.PostQuantum = false
	fpr := newKeyThroughRunner(t, app, "never")

	if err := app.finishNewKey(t.Context(), fpr, "never", runWithoutConfirm(app)); err != nil {
		t.Fatal(err)
	}

	if kyber := postQuantumSubkeyFprs(findKey(t, app, fpr)); len(kyber) != 0 {
		t.Errorf("Kyber subkeys = %v, want none", kyber)
	}
	if strings.Contains(out.String(), "post-quantum") {
		t.Errorf("post-quantum text printed without PQ gpg:\n%s", out.String())
	}
}

// "Add post-quantum subkey" is offered only for an own key that is still
// usable: gpg adds a subkey to an expired key, already expired.
func TestKeyActionOptionsAddPostQuantumSubkey(t *testing.T) {
	now := pqTestCreated.Add(time.Hour)
	expired := pqTestKey()
	expired.Expires = now.Add(-time.Minute)
	revoked := pqTestKey()
	revoked.Validity = "r"
	cases := []struct {
		name      string
		key       gpg.Key
		hasSecret bool
		pqGPG     bool
		want      bool
	}{
		{"own usable key, PQ gpg", pqTestKey(), true, true, true},
		{"gpg not PQ-capable", pqTestKey(), true, false, false},
		{"public key only", pqTestKey(), false, true, false},
		{"primary expired", expired, true, true, false},
		{"primary revoked", revoked, true, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			app := &App{}
			app.GPG.Capabilities.PostQuantum = c.pqGPG
			offered := slices.ContainsFunc(app.keyActionOptions(c.key, c.hasSecret, now), func(o huh.Option[keyAction]) bool {
				return o.Value == actionAddPQSubkey
			})
			if offered != c.want {
				t.Errorf("Add post-quantum subkey offered = %v, want %v", offered, c.want)
			}
		})
	}
}

// The new-key note promises a post-quantum subkey, so whether the user
// declines that step or gpg fails it, the user learns how to add one later.
func TestFinishNewKeyPointsToActionWhenKyberStepDoesNotRun(t *testing.T) {
	cases := []struct {
		name    string
		ran     bool
		err     error
		wantErr error
	}{
		{"declined at the confirm", false, nil, nil},
		{"gpg failed", true, errGPGFailed, errGPGFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			app, out, home := newTestApp(t)
			app.GPG.Capabilities.PostQuantum = true
			// An hour old, so nothing waits for the clock.
			fpr := gpgtest.GenerateKeyAt(t, app.Runner.Bin(), home, "New <new@example.org>", time.Now().Add(-time.Hour))
			kyberLabel := gpg.AddKyberSubkeyCommand(fpr, "never").Label()
			run := func(ctx context.Context, cmd gpg.Command) (bool, error) {
				if cmd.Label() == kyberLabel {
					return c.ran, c.err
				}
				return runWithoutConfirm(app)(ctx, cmd)
			}

			err := app.finishNewKey(t.Context(), fpr, "never", run)

			if !errors.Is(err, c.wantErr) || (c.wantErr == nil && err != nil) {
				t.Errorf("err = %v, want %v", err, c.wantErr)
			}
			if !strings.Contains(out.String(), `"Add post-quantum subkey"`) {
				t.Errorf("no pointer to the Add post-quantum subkey action:\n%s", out.String())
			}
		})
	}
}

// The note warns of every passphrase window keygen can open: a weak
// passphrase gets a second confirm window, and some desktops open pinentry
// behind other windows. With PQ gpg it adds the Kyber step's second prompt
// (U2), since gpg can't reuse the new passphrase across commands.
func TestNewKeyNote(t *testing.T) {
	windowHints := []string{"weak", "behind your other windows"}
	cases := []struct {
		postQuantum bool
		want        []string
		dontWant    string
	}{
		{false, windowHints, "post-quantum"},
		{true, append(windowHints, "post-quantum subkey", "once more", gpg22ImportNote), ""},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("postQuantum=%v", c.postQuantum), func(t *testing.T) {
			got := newKeyNote(c.postQuantum)
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("%q lacks %q", got, want)
				}
			}
			if c.dontWant != "" && strings.Contains(got, c.dontWant) {
				t.Errorf("%q mentions %q", got, c.dontWant)
			}
		})
	}
}
