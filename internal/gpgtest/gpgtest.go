// Package gpgtest provides isolated gpg home directories and test keys for
// integration tests against the real gpg binary.
package gpgtest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Binary returns the absolute path of gpg, skipping the test when gpg is absent.
func Binary(t testing.TB) string {
	t.Helper()
	bin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed")
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		t.Fatalf("resolve gpg path: %v", err)
	}
	return abs
}

// SkipUnlessPostQuantum skips the test unless gpg (at version) can encrypt
// post-quantum. With CRYPTOSIS_TEST_PQ=require it fails instead, so a CI job
// whose gpg must support post-quantum can't pass by skipping these tests.
func SkipUnlessPostQuantum(t testing.TB, capable bool, version string) {
	t.Helper()
	if capable {
		return
	}
	if os.Getenv("CRYPTOSIS_TEST_PQ") == "require" {
		t.Fatalf("gpg %s cannot encrypt post-quantum, but CRYPTOSIS_TEST_PQ=require", version)
	}
	t.Skipf("gpg %s cannot encrypt post-quantum", version)
}

// NewHome creates an empty gpg home directory and stops its agent on cleanup.
// It lives under /tmp because agent socket paths are limited to ~100 bytes,
// which t.TempDir on macOS easily exceeds.
func NewHome(t testing.TB, bin string) string {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "cgt") //nolint:usetesting // see doc comment: short path needed for sockets
	if err != nil {
		t.Fatalf("create gpg home: %v", err)
	}
	// Loopback lets fixtures create passphrase-less keys without a pinentry;
	// the fake pinentry covers tests that drive cryptosis's Runner (which never
	// passes --pinentry-mode), e.g. key generation without a passphrase.
	conf := "allow-loopback-pinentry\npinentry-program " + writeFakePinentry(t) + "\n"
	if err := os.WriteFile(filepath.Join(home, "gpg-agent.conf"), []byte(conf), 0o600); err != nil {
		t.Fatalf("write gpg-agent.conf: %v", err)
	}
	t.Cleanup(func() {
		gpgconf := filepath.Join(filepath.Dir(bin), "gpgconf")
		_ = exec.Command(gpgconf, "--homedir", home, "--kill", "all").Run() //nolint:gosec // G204: test helper
		_ = os.RemoveAll(home)
	})
	return home
}

// writeFakePinentry installs an assuan pinentry that succeeds every prompt
// with an empty secret, so passphrase-less key generation and use work in
// headless tests through the real gpg-agent path.
func writeFakePinentry(t testing.TB) string {
	t.Helper()
	script := `#!/bin/sh
# Minimal assuan pinentry: greet first (the agent waits for it), then OK every
# request; GETPIN with no data line yields an empty passphrase, CONFIRM accepts.
printf 'OK fake pinentry\n'
while IFS= read -r line; do
  case "$line" in
    BYE*) printf 'OK\n'; exit 0 ;;
    *) printf 'OK\n' ;;
  esac
done
`
	path := filepath.Join(t.TempDir(), "fake-pinentry")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // G306: gpg-agent must execute it
		t.Fatalf("write fake pinentry: %v", err)
	}
	return path
}

// GenerateKey creates a passphrase-less key for uid and returns its fingerprint.
func GenerateKey(t testing.TB, bin, home, uid string) string {
	t.Helper()
	return GenerateKeyAt(t, bin, home, uid, time.Time{})
}

// GenerateKeyAt is GenerateKey with the key created at created (zero: now),
// for tests that need subkeys of a known age without sleeping.
func GenerateKeyAt(t testing.TB, bin, home, uid string, created time.Time) string {
	t.Helper()
	out := runAt(t, bin, home, created, "--status-fd", "1", "--quick-generate-key", uid, "future-default", "default", "2y")
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		isKeyCreated := len(fields) == 4 && fields[0] == "[GNUPG:]" && fields[1] == "KEY_CREATED"
		if isKeyCreated {
			return fields[3]
		}
	}
	t.Fatalf("generate key: no KEY_CREATED status in %q", out)
	return ""
}

// AddKyberSubkey adds a non-expiring ky768_cv25519 encryption subkey to the
// passphrase-less key fpr, created at created (zero: now). It needs a gpg
// that supports Kyber.
func AddKyberSubkey(t testing.TB, bin, home, fpr string, created time.Time) {
	t.Helper()
	runAt(t, bin, home, created, "--quick-add-key", fpr, "ky768_cv25519", "encr", "never")
}

// runAt runs gpg with a loopback empty passphrase, and with gpg's clock set
// to created when it is not zero; it returns stdout.
func runAt(t testing.TB, bin, home string, created time.Time, args ...string) []byte {
	t.Helper()
	base := []string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}
	if !created.IsZero() {
		base = append(base, "--faked-system-time", strconv.FormatInt(created.Unix(), 10))
	}
	cmd := exec.Command(bin, append(base, args...)...) //nolint:gosec // G204: test helper
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return out
}
