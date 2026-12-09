package gpg

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/turiya-fps/cryptosis/internal/gpgtest"
)

// newPQRunner returns a runner for an empty home, skipping the test unless
// the local gpg can encrypt post-quantum.
func newPQRunner(t *testing.T) (*Runner, string) {
	t.Helper()
	runner, home := newTestRunner(t)
	info, err := runner.Probe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	gpgtest.SkipUnlessPostQuantum(t, info.Capabilities.PostQuantum, info.Version.String())
	return runner, home
}

// decryptedWith decrypts ciphertext and returns the algorithm of the subkey
// that decrypted it.
func decryptedWith(t *testing.T, runner *Runner, ciphertext []byte, wantPlaintext string) int {
	t.Helper()
	result, err := runner.Run(t.Context(), DecryptCommand().WithStdin(bytes.NewReader(ciphertext)))
	if err != nil || !DecryptSucceeded(result) {
		t.Fatalf("decrypt: err=%v exit=%d stderr=%s", err, result.ExitCode, result.Stderr)
	}
	if string(result.Stdout) != wantPlaintext {
		t.Errorf("plaintext = %q, want %q", result.Stdout, wantPlaintext)
	}
	_, algo, ok := DecryptionKeyAlgo(result.Status)
	if !ok {
		t.Fatalf("no decryption key in %+v", result.Status)
	}
	return algo
}

func encryptOrFail(t *testing.T, runner *Runner, recipients []EncryptTo, plaintext string) []byte {
	t.Helper()
	cmd := must(t)(EncryptCommand(recipients, "", true, false, false)).WithStdin(strings.NewReader(plaintext))
	result, err := runner.Run(t.Context(), cmd)
	if err != nil || !result.Succeeded("END_ENCRYPTION") {
		t.Fatalf("encrypt: err=%v exit=%d stderr=%s", err, result.ExitCode, result.Stderr)
	}
	return result.Stdout
}

func TestPinnedEncryptionUsesOlderKyberSubkey(t *testing.T) {
	runner, home := newPQRunner(t)
	now := time.Now()
	fpr := gpgtest.GenerateKeyAt(t, runner.Bin(), home, "Pinned <pinned@example.org>", now.Add(-2*time.Minute))
	gpgtest.AddKyberSubkey(t, runner.Bin(), home, fpr, now.Add(-time.Minute))
	addSubkey(t, runner.Bin(), home, fpr) // cv25519, newest
	kyber, ok := listOneKey(t, runner, fpr, false).PostQuantumSubkey(time.Now())
	if !ok {
		t.Fatal("no usable Kyber subkey")
	}

	unpinned := encryptOrFail(t, runner, []EncryptTo{{Fpr: fpr}}, "unpinned")
	pinned := encryptOrFail(t, runner, []EncryptTo{{Fpr: kyber.Fingerprint, Pinned: true}}, "pinned")

	// gpg itself picks the newest encryption subkey, here cv25519.
	if algo := decryptedWith(t, runner, unpinned, "unpinned"); algo == KyberAlgo {
		t.Errorf("unpinned encryption used Kyber; this test no longer shows that pinning is needed")
	}
	if algo := decryptedWith(t, runner, pinned, "pinned"); algo != KyberAlgo {
		t.Errorf("pinned encryption used algorithm %d, want Kyber (%d)", algo, KyberAlgo)
	}
}

// mixedRecipients is a sender holding a key with a Kyber subkey (its own)
// and a classical key from another home.
type mixedRecipients struct {
	pq, classical      *Runner
	kyberSubkey, cvFpr string
}

func newMixedRecipients(t *testing.T) mixedRecipients {
	t.Helper()
	pq, pqHome := newPQRunner(t)
	classical, classicalHome := newTestRunner(t)
	pqFpr := gpgtest.GenerateKey(t, pq.Bin(), pqHome, "Quantum <pq@example.org>")
	gpgtest.AddKyberSubkey(t, pq.Bin(), pqHome, pqFpr, time.Time{})
	cvFpr := gpgtest.GenerateKey(t, classical.Bin(), classicalHome, "Classical <classical@example.org>")
	imported, err := pq.Run(t.Context(), ImportCommand().WithStdin(bytes.NewReader(exportPublicKey(t, classical.Bin(), classicalHome, cvFpr))))
	if err != nil || !imported.Succeeded() {
		t.Fatalf("import classical key: err=%v stderr=%s", err, imported.Stderr)
	}
	kyber, ok := listOneKey(t, pq, pqFpr, false).PostQuantumSubkey(time.Now())
	if !ok {
		t.Fatal("no usable Kyber subkey")
	}
	return mixedRecipients{pq: pq, classical: classical, kyberSubkey: kyber.Fingerprint, cvFpr: cvFpr}
}

func TestMixedRecipientsEachDecrypt(t *testing.T) {
	f := newMixedRecipients(t)

	ciphertext := encryptOrFail(t, f.pq, []EncryptTo{{Fpr: f.kyberSubkey, Pinned: true}, {Fpr: f.cvFpr}}, "to both")

	if algo := decryptedWith(t, f.pq, ciphertext, "to both"); algo != KyberAlgo {
		t.Errorf("post-quantum recipient decrypted with algorithm %d, want Kyber", algo)
	}
	if algo := decryptedWith(t, f.classical, ciphertext, "to both"); algo == KyberAlgo {
		t.Error("classical recipient decrypted with Kyber")
	}
}

func TestRequirePQRejectsClassicalRecipient(t *testing.T) {
	f := newMixedRecipients(t)
	encrypt := func(recipients []EncryptTo) Result {
		cmd := must(t)(EncryptCommand(recipients, "", true, true, false)).WithStdin(strings.NewReader("data"))
		result, err := f.pq.Run(t.Context(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	mixed := encrypt([]EncryptTo{{Fpr: f.kyberSubkey, Pinned: true}, {Fpr: f.cvFpr}})
	pqOnly := encrypt([]EncryptTo{{Fpr: f.kyberSubkey, Pinned: true}})

	if mixed.Succeeded("END_ENCRYPTION") || !mixed.Status.Has("INV_RECP") {
		t.Errorf("mixed list with --require-pqc-encryption: exit=%d status=%+v, want INV_RECP", mixed.ExitCode, mixed.Status)
	}
	if !pqOnly.Succeeded("END_ENCRYPTION") {
		t.Errorf("post-quantum-only list refused: exit=%d stderr=%s", pqOnly.ExitCode, pqOnly.Stderr)
	}
}

func TestImportFailedOnUnknownKeyVersion(t *testing.T) {
	recorded, err := os.ReadFile("testdata/pq/import-pq-2.2.27.stderr")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		r    Result
		want bool
	}{
		{"gpg 2.2 reading a Kyber subkey", Result{ExitCode: 2, Stderr: recorded}, true},
		{"other import failure", Result{ExitCode: 2, Stderr: []byte("gpg: no valid OpenPGP data found.\n")}, false},
		{"success", Result{ExitCode: 0}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ImportFailedOnUnknownKeyVersion(c.r); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// gpg 2.4 lists an own key whose public key carries a Kyber subkey in full,
// then exits 2: it can't compute that subkey's keygrip ("Invalid public key
// algorithm"), and its only status line is the generic FAILURE.
func TestKyberKeygripFailure(t *testing.T) {
	readFixture := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("testdata/pq/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	parse := func(name string) []Key {
		t.Helper()
		keys, err := ParseKeys(readFixture(name))
		if err != nil {
			t.Fatal(err)
		}
		return keys
	}
	failure := ParseStatus(readFixture("list-secret-2.4.status"))
	withError := append(ParseStatus([]byte("[GNUPG:] ERROR keylist.getkey 1\n")), failure...)

	tests := map[string]struct {
		result Result
		keys   []Key
		want   []string // fingerprints of the keys reported, when tolerated
		wantOK bool
	}{
		"gpg 2.4 listing with an unreadable Kyber subkey": {
			result: Result{ExitCode: 2, Status: failure}, keys: parse("sec-2.4.colons"),
			want: []string{"320C51D7F25394B322A4CD562D2AA118CF957715"}, wantOK: true,
		},
		"listing succeeded":          {result: Result{ExitCode: 0}, keys: parse("sec-2.4.colons")},
		"another exit code":          {result: Result{ExitCode: 1, Status: failure}, keys: parse("sec-2.4.colons")},
		"no status line":             {result: Result{ExitCode: 2}, keys: parse("sec-2.4.colons")},
		"a specific error too":       {result: Result{ExitCode: 2, Status: withError}, keys: parse("sec-2.4.colons")},
		"no unreadable Kyber subkey": {result: Result{ExitCode: 2, Status: failure}, keys: parse("sec-2.5.colons")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, ok := KyberKeygripFailure(tc.result, tc.keys)

			var fprs []string
			for _, key := range got {
				fprs = append(fprs, key.Fingerprint)
			}
			if ok != tc.wantOK || !slices.Equal(fprs, tc.want) {
				t.Errorf("KyberKeygripFailure = %v, %v; want %v, %v", fprs, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// The fixture key (testdata/pq/pub-pq-2.5.asc, made on gpg 2.5.24) has an
// ed25519 primary key, a cv25519 subkey and a newer Kyber subkey.
// pub-pq-2.5-compat.asc is its compatible export, without the Kyber subkey.
const (
	pqFixtureFpr       = "5242957ACBA7EA379B3A43312AD791B58AEB1CE1"
	pqFixtureCv25519ID = "C006C6D4E40146AF"
	pqFixtureKyberID   = "1D02F400CECE4137"
)

// TestPostQuantumFixtureImports imports the fixture key into the local gpg
// and encrypts to its primary fingerprint, as cryptosis does for a recipient
// it doesn't pin. Every gpg imports the compatible export; gpg 2.2 can't
// import the full key, and gpg 2.4 imports it but encrypts to cv25519.
func TestPostQuantumFixtureImports(t *testing.T) {
	runner, _ := newTestRunner(t)
	info, err := runner.Probe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// gpg 2.3 is the first to read v5 key packets, which Kyber subkeys use
	// (GnuPG NEWS, 2.3.0: "Support v5 keys and signatures").
	readsV5Keys := info.Version.AtLeast(Version{Major: 2, Minor: 3})
	fullKeyEncryptsTo := ""
	switch {
	case info.Capabilities.PostQuantum:
		fullKeyEncryptsTo = pqFixtureKyberID // the newest encryption subkey
	case !info.Version.AtLeast(Version{Major: 2, Minor: 5}):
		fullKeyEncryptsTo = pqFixtureCv25519ID // the Kyber subkey is unusable
	default:
		// gpg 2.5 before PQMinVersion: untested, so only encryption is checked.
	}
	cases := []struct {
		name       string
		file       string
		imports    bool
		encryptsTo string
	}{
		{"compatible export", "pub-pq-2.5-compat.asc", true, pqFixtureCv25519ID},
		{"full key", "pub-pq-2.5.asc", readsV5Keys, fullKeyEncryptsTo},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			runner, _ := newTestRunner(t)
			data, err := os.ReadFile("testdata/pq/" + c.file)
			if err != nil {
				t.Fatal(err)
			}

			preview, err := runner.Run(t.Context(), ImportPreviewCommand().WithStdin(bytes.NewReader(data)))
			if err != nil {
				t.Fatal(err)
			}
			if !c.imports {
				if preview.Succeeded() || !ImportFailedOnUnknownKeyVersion(preview) {
					t.Errorf("import preview on gpg %s: exit=%d stderr=%s, want a failure on the unknown key version",
						info.Version, preview.ExitCode, preview.Stderr)
				}
				return
			}
			if !preview.Succeeded() {
				t.Fatalf("import preview: exit=%d stderr=%s", preview.ExitCode, preview.Stderr)
			}
			imported, err := runner.Run(t.Context(), ImportCommand().WithStdin(bytes.NewReader(data)))
			if err != nil || !imported.Succeeded("IMPORT_OK") {
				t.Fatalf("import: err=%v exit=%d stderr=%s", err, imported.ExitCode, imported.Stderr)
			}

			ciphertext := encryptOrFail(t, runner, []EncryptTo{{Fpr: pqFixtureFpr}}, "to the fixture")
			if c.encryptsTo == "" {
				return
			}
			if got, want := encryptedTo(t, runner, ciphertext), []string{c.encryptsTo}; !slices.Equal(got, want) {
				t.Errorf("encrypted to key IDs %q, want %q", got, want)
			}
		})
	}
}

// encryptedTo returns the key IDs ciphertext is encrypted to, from the
// ENC_TO lines gpg reports even when it holds none of the secret keys.
func encryptedTo(t *testing.T, runner *Runner, ciphertext []byte) []string {
	t.Helper()
	result, err := runner.Run(t.Context(), DecryptCommand().WithStdin(bytes.NewReader(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	var keyIDs []string
	for _, line := range result.Status {
		if line.Keyword == "ENC_TO" && len(line.Args) > 0 {
			keyIDs = append(keyIDs, line.Args[0])
		}
	}
	return keyIDs
}
