package gpg

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/turiya-fps/cryptosis/internal/gpgtest"
)

func TestEncryptCommandArgv(t *testing.T) {
	runner := &Runner{bin: "/usr/bin/gpg"}

	plain := runner.Argv(must(t)(EncryptCommand(encryptTo(strings.Repeat("A", 40)), "", false, false, false)))
	signed := runner.Argv(must(t)(EncryptCommand(
		encryptTo(strings.Repeat("A", 40), strings.Repeat("B", 40)),
		strings.Repeat("C", 40), true, false, true)))

	wantPlain := "/usr/bin/gpg --batch --status-fd 3 --encrypt --recipient " + strings.Repeat("A", 40) + " --no-armor"
	if got := strings.Join(plain, " "); got != wantPlain {
		t.Errorf("plain = %q, want %q", got, wantPlain)
	}
	wantSigned := "/usr/bin/gpg --batch --status-fd 3 --encrypt --recipient " + strings.Repeat("A", 40) +
		" --recipient " + strings.Repeat("B", 40) +
		" --sign --local-user " + strings.Repeat("C", 40) +
		" --trust-model always --armor"
	if got := strings.Join(signed, " "); got != wantSigned {
		t.Errorf("signed = %q, want %q", got, wantSigned)
	}
}

func TestEncryptCommandPostQuantumArgv(t *testing.T) {
	runner := &Runner{bin: "/usr/bin/gpg"}
	primary := strings.Repeat("A", 40)
	kyber := strings.Repeat("B", 64)
	tests := map[string]struct {
		recipients []EncryptTo
		requirePQ  bool
		want       string
	}{
		"pinned Kyber subkey next to a primary": {
			recipients: []EncryptTo{{Fpr: kyber, Pinned: true}, {Fpr: primary}},
			want:       "--encrypt --recipient " + kyber + "! --recipient " + primary + " --no-armor",
		},
		"pinned v4 fingerprint": {
			recipients: []EncryptTo{{Fpr: primary, Pinned: true}},
			want:       "--encrypt --recipient " + primary + "! --no-armor",
		},
		"require post-quantum encryption": {
			recipients: []EncryptTo{{Fpr: kyber, Pinned: true}},
			requirePQ:  true,
			want:       "--encrypt --recipient " + kyber + "! --require-pqc-encryption --no-armor",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cmd, err := EncryptCommand(tc.recipients, "", false, tc.requirePQ, false)
			if err != nil {
				t.Fatalf("EncryptCommand: %v", err)
			}

			got := strings.Join(runner.Argv(cmd), " ")

			if want := "/usr/bin/gpg --batch --status-fd 3 " + tc.want; got != want {
				t.Errorf("argv = %q\nwant   %q", got, want)
			}
		})
	}
}

func TestEncryptCommandRejectsInvalidFingerprints(t *testing.T) {
	for name, fpr := range map[string]string{
		"empty":                 "",
		"key ID":                strings.Repeat("A", 16),
		"lower case":            strings.Repeat("a", 40),
		"already pinned":        strings.Repeat("A", 40) + "!",
		"name instead of a fpr": "alice@example.org",
		"option-like":           "--trust-model",
	} {
		for _, pinned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s pinned=%v", name, pinned), func(t *testing.T) {
				recipients := []EncryptTo{{Fpr: strings.Repeat("C", 40)}, {Fpr: fpr, Pinned: pinned}}

				_, err := EncryptCommand(recipients, "", false, false, false)

				if err == nil {
					t.Errorf("EncryptCommand accepted recipient %q", fpr)
				}
			})
		}
	}
}

// must fails the test when building a command fails.
func must(t *testing.T) func(Command, error) Command {
	return func(cmd Command, err error) Command {
		t.Helper()
		if err != nil {
			t.Fatalf("build command: %v", err)
		}
		return cmd
	}
}

// encryptTo lists unpinned recipients.
func encryptTo(fprs ...string) []EncryptTo {
	recipients := make([]EncryptTo, 0, len(fprs))
	for _, fpr := range fprs {
		recipients = append(recipients, EncryptTo{Fpr: fpr})
	}
	return recipients
}

func TestSignAndVerifyCommandArgv(t *testing.T) {
	runner := &Runner{bin: "/usr/bin/gpg"}

	detached := runner.Argv(SignCommand(SignDetached, strings.Repeat("A", 40), false))
	clearsignedArgv := runner.Argv(SignCommand(SignClearsign, "", false))
	verify := runner.Argv(VerifyCommand("/tmp/doc.sig", "/tmp/doc"))

	if got := strings.Join(detached, " "); got != "/usr/bin/gpg --batch --status-fd 3 --detach-sign --local-user "+strings.Repeat("A", 40)+" --no-armor" {
		t.Errorf("detached = %q", got)
	}
	if got := strings.Join(clearsignedArgv, " "); got != "/usr/bin/gpg --batch --status-fd 3 --clearsign" {
		t.Errorf("clearsign = %q", got)
	}
	if got := strings.Join(verify, " "); !strings.HasSuffix(got, "--verify -- /tmp/doc.sig /tmp/doc") {
		t.Errorf("verify = %q", got)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	runner, home := newTestRunner(t)
	fpr := gpgtest.GenerateKey(t, runner.Bin(), home, "Own <own@example.org>")
	plaintext := []byte("secret plans\nsecond line\n")
	ctx := context.Background()

	encrypted, err := runner.Run(ctx, must(t)(EncryptCommand(encryptTo(fpr), "", false, false, false)).WithStdin(bytes.NewReader(plaintext)))
	if err != nil || !encrypted.Succeeded("BEGIN_ENCRYPTION", "END_ENCRYPTION") {
		t.Fatalf("encrypt: err=%v exit=%d status=%+v stderr=%s", err, encrypted.ExitCode, encrypted.Status, encrypted.Stderr)
	}
	if bytes.Contains(encrypted.Stdout, plaintext) || len(encrypted.Stdout) == 0 {
		t.Errorf("ciphertext missing or contains plaintext: %q", encrypted.Stdout)
	}

	decrypted, err := runner.Run(ctx, DecryptCommand().WithStdin(bytes.NewReader(encrypted.Stdout)))
	if err != nil || !decrypted.Succeeded("BEGIN_DECRYPTION", "END_DECRYPTION") {
		t.Fatalf("decrypt: err=%v exit=%d status=%+v stderr=%s", err, decrypted.ExitCode, decrypted.Status, decrypted.Stderr)
	}
	if !bytes.Equal(decrypted.Stdout, plaintext) {
		t.Errorf("round trip = %q, want %q", decrypted.Stdout, plaintext)
	}
	if len(ParseSignatures(decrypted.Status)) != 0 {
		t.Errorf("unsigned message reported signatures: %+v", ParseSignatures(decrypted.Status))
	}
}

func TestEncryptSignDecryptReportsSignature(t *testing.T) {
	runner, home := newTestRunner(t)
	fpr := gpgtest.GenerateKey(t, runner.Bin(), home, "Own <own@example.org>")
	ctx := context.Background()

	encrypted, err := runner.Run(ctx, must(t)(EncryptCommand(encryptTo(fpr), fpr, false, false, true)).WithStdin(strings.NewReader("hello")))
	if err != nil || !encrypted.Succeeded("END_ENCRYPTION") {
		t.Fatalf("encrypt+sign: err=%v exit=%d stderr=%s", err, encrypted.ExitCode, encrypted.Stderr)
	}
	decrypted, err := runner.Run(ctx, DecryptCommand().WithStdin(bytes.NewReader(encrypted.Stdout)))
	if err != nil || !decrypted.Succeeded("END_DECRYPTION") {
		t.Fatalf("decrypt: err=%v exit=%d stderr=%s", err, decrypted.ExitCode, decrypted.Stderr)
	}

	signatures := ParseSignatures(decrypted.Status)
	if len(signatures) != 1 || signatures[0].Outcome != SigGood || signatures[0].Fingerprint != fpr {
		t.Fatalf("signatures = %+v, want one good signature by %s", signatures, fpr)
	}
	if signatures[0].TrustKeyword != "TRUST_ULTIMATE" {
		t.Errorf("trust = %q, want TRUST_ULTIMATE for own key", signatures[0].TrustKeyword)
	}
	if !strings.Contains(signatures[0].UserID, "own@example.org") {
		t.Errorf("user id = %q", signatures[0].UserID)
	}
}

func TestEncryptToUntrustedKeyNeedsTrustModelAlways(t *testing.T) {
	peer, peerHome := newTestRunner(t)
	peerFpr := gpgtest.GenerateKey(t, peer.Bin(), peerHome, "Peer <peer@example.org>")
	peerKey := exportPublicKey(t, peer.Bin(), peerHome, peerFpr)
	runner, _ := newTestRunner(t)
	if _, err := runner.Run(context.Background(), ImportCommand().WithStdin(bytes.NewReader(peerKey))); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	refused, err := runner.Run(ctx, must(t)(EncryptCommand(encryptTo(peerFpr), "", false, false, false)).WithStdin(strings.NewReader("data")))
	if err != nil {
		t.Fatal(err)
	}
	if refused.Succeeded("END_ENCRYPTION") {
		t.Fatalf("encryption to unverified key unexpectedly worked: %+v", refused.Status)
	}

	allowed, err := runner.Run(ctx, must(t)(EncryptCommand(encryptTo(peerFpr), "", true, false, false)).WithStdin(strings.NewReader("data")))
	if err != nil || !allowed.Succeeded("END_ENCRYPTION") {
		t.Fatalf("encrypt with --trust-model always: err=%v exit=%d stderr=%s", err, allowed.ExitCode, allowed.Stderr)
	}
}

func TestDetachedSignAndVerify(t *testing.T) {
	runner, home := newTestRunner(t)
	fpr := gpgtest.GenerateKey(t, runner.Bin(), home, "Signer <signer@example.org>")
	data := []byte("the document")
	ctx := context.Background()

	sign, err := runner.Run(ctx, SignCommand(SignDetached, fpr, false).WithStdin(bytes.NewReader(data)))
	if err != nil || !sign.Succeeded("SIG_CREATED") {
		t.Fatalf("sign: err=%v exit=%d stderr=%s", err, sign.ExitCode, sign.Stderr)
	}

	sigPath := testFile(t, "doc.sig", sign.Stdout)
	docPath := testFile(t, "doc", data)
	verified, err := runner.Run(ctx, VerifyCommand(sigPath, docPath))
	if err != nil || verified.ExitCode != 0 {
		t.Fatalf("verify: err=%v exit=%d stderr=%s", err, verified.ExitCode, verified.Stderr)
	}
	if sigs := ParseSignatures(verified.Status); len(sigs) != 1 || sigs[0].Fingerprint != fpr {
		t.Errorf("signatures = %+v", sigs)
	}

	corrupted := append([]byte(nil), sign.Stdout...)
	corrupted[len(corrupted)-10] ^= 0xff // corrupt inside the signature MPI, not the unhashed subpackets
	sigPath = testFile(t, "doc.sig", corrupted)
	tampered, err := runner.Run(ctx, VerifyCommand(sigPath, docPath))
	if err != nil {
		t.Fatal(err)
	}
	if tampered.ExitCode == 0 {
		t.Errorf("corrupted signature verified: exit=%d", tampered.ExitCode)
	}
	if sigs := ParseSignatures(tampered.Status); len(sigs) != 1 || sigs[0].Outcome != SigBad {
		t.Errorf("signatures = %+v, want one bad", sigs)
	}
}

func TestClearsignDecryptExtractsAndVerifies(t *testing.T) {
	runner, home := newTestRunner(t)
	fpr := gpgtest.GenerateKey(t, runner.Bin(), home, "Signer <signer@example.org>")
	message := "line one\nline two\n"
	ctx := context.Background()

	signed, err := runner.Run(ctx, SignCommand(SignClearsign, fpr, false).WithStdin(strings.NewReader(message)))
	if err != nil || !signed.Succeeded("SIG_CREATED") {
		t.Fatalf("clearsign: err=%v exit=%d stderr=%s", err, signed.ExitCode, signed.Stderr)
	}
	if kind := DetectArmor(signed.Stdout); kind != ArmorSignedMessage {
		t.Fatalf("clearsign output classified %v", kind)
	}

	verified, err := runner.Run(ctx, DecryptCommand().WithStdin(bytes.NewReader(signed.Stdout)))
	if err != nil || verified.ExitCode != 0 {
		t.Fatalf("verify clearsign: err=%v exit=%d stderr=%s", err, verified.ExitCode, verified.Stderr)
	}
	if !strings.Contains(string(verified.Stdout), message) {
		t.Errorf("extracted text %q lacks original", verified.Stdout)
	}
	if sigs := ParseSignatures(verified.Status); len(sigs) != 1 || sigs[0].Outcome != SigGood {
		t.Errorf("signatures = %+v, want one good", sigs)
	}

	tampered := bytes.Replace(signed.Stdout, []byte("line one"), []byte("line 0ne"), 1)
	bad, err := runner.Run(ctx, DecryptCommand().WithStdin(bytes.NewReader(tampered)))
	if err != nil {
		t.Fatal(err)
	}
	if bad.ExitCode == 0 {
		t.Errorf("tampered clearsign verified: exit=%d", bad.ExitCode)
	}
	if sigs := ParseSignatures(bad.Status); len(sigs) != 1 || sigs[0].Outcome != SigBad {
		t.Errorf("signatures = %+v, want one bad", sigs)
	}
	// gpg still emits the message text when the signature fails; the UI can
	// offer to keep it with a warning.
	if !strings.Contains(string(bad.Stdout), "line 0ne") {
		t.Errorf("text of tampered message not extracted: %q", bad.Stdout)
	}
}

// missingSignerFixture: the sender signs with a key the recipient does not
// hold; the recipient's runner holds only its own key.
type missingSignerFixture struct {
	sender, recipient       *Runner
	senderHome              string
	senderFpr, recipientFpr string
}

func newMissingSignerFixture(t *testing.T) missingSignerFixture {
	t.Helper()
	sender, senderHome := newTestRunner(t)
	recipient, recipientHome := newTestRunner(t)
	f := missingSignerFixture{
		sender:       sender,
		recipient:    recipient,
		senderHome:   senderHome,
		senderFpr:    gpgtest.GenerateKey(t, sender.Bin(), senderHome, "Sender <sender@example.org>"),
		recipientFpr: gpgtest.GenerateKey(t, recipient.Bin(), recipientHome, "Recipient <recipient@example.org>"),
	}
	recipientKey := exportPublicKey(t, recipient.Bin(), recipientHome, f.recipientFpr)
	if _, err := sender.Run(context.Background(), ImportCommand().WithStdin(bytes.NewReader(recipientKey))); err != nil {
		t.Fatal(err)
	}
	return f
}

// encryptSigned encrypts plaintext to the recipient, signed by the sender,
// as binary OpenPGP.
func (f missingSignerFixture) encryptSigned(t *testing.T, plaintext string) []byte {
	t.Helper()
	cmd := must(t)(EncryptCommand(encryptTo(f.recipientFpr), f.senderFpr, true, false, false)).WithStdin(strings.NewReader(plaintext))
	encrypted, err := f.sender.Run(context.Background(), cmd)
	if err != nil || !encrypted.Succeeded("END_ENCRYPTION") {
		t.Fatalf("encrypt+sign: err=%v exit=%d stderr=%s", err, encrypted.ExitCode, encrypted.Stderr)
	}
	return encrypted.Stdout
}

func TestDecryptWithMissingSignerKeyIsAccepted(t *testing.T) {
	f := newMissingSignerFixture(t)
	ciphertext := f.encryptSigned(t, "hello")

	decrypted, err := f.recipient.Run(context.Background(), DecryptCommand().WithStdin(bytes.NewReader(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("gpg exit code with missing signer key: %d", decrypted.ExitCode)
	if !DecryptSucceeded(decrypted) {
		t.Fatalf("not accepted: exit=%d status=%+v stderr=%s", decrypted.ExitCode, decrypted.Status, decrypted.Stderr)
	}
	if string(decrypted.Stdout) != "hello" {
		t.Errorf("plaintext = %q, want %q", decrypted.Stdout, "hello")
	}
	sigs := ParseSignatures(decrypted.Status)
	if len(sigs) != 1 || !sigs[0].ErrNoPubKey {
		t.Fatalf("signatures = %+v, want one ERRSIG no-public-key", sigs)
	}
	if want := f.senderFpr[len(f.senderFpr)-16:]; sigs[0].KeyID != want {
		t.Errorf("key id = %q, want %q", sigs[0].KeyID, want)
	}
}

func TestDecryptRejectsTamperedCiphertext(t *testing.T) {
	f := newMissingSignerFixture(t)
	ciphertext := f.encryptSigned(t, "hello")
	ciphertext[len(ciphertext)-10] ^= 0x01

	decrypted, err := f.recipient.Run(context.Background(), DecryptCommand().WithStdin(bytes.NewReader(ciphertext)))
	if err != nil {
		t.Fatal(err)
	}
	if DecryptSucceeded(decrypted) {
		t.Fatalf("tampered ciphertext accepted: exit=%d status=%+v", decrypted.ExitCode, decrypted.Status)
	}
}

func TestDecryptRejectsSignedOnlyDataWithMissingKey(t *testing.T) {
	f := newMissingSignerFixture(t)
	signed, err := f.sender.Run(context.Background(), SignCommand(SignInline, f.senderFpr, false).WithStdin(strings.NewReader("hello")))
	if err != nil || !signed.Succeeded("SIG_CREATED") {
		t.Fatalf("sign: err=%v exit=%d stderr=%s", err, signed.ExitCode, signed.Stderr)
	}

	decrypted, err := f.recipient.Run(context.Background(), DecryptCommand().WithStdin(bytes.NewReader(signed.Stdout)))
	if err != nil {
		t.Fatal(err)
	}
	if DecryptSucceeded(decrypted) {
		t.Fatalf("unverifiable signed-only data accepted: exit=%d status=%+v", decrypted.ExitCode, decrypted.Status)
	}
	if sigs := ParseSignatures(decrypted.Status); len(sigs) != 1 || !sigs[0].ErrNoPubKey {
		t.Errorf("signatures = %+v, want one ERRSIG no-public-key for the fetch offer", sigs)
	}
}

func TestDecryptRejectsAlteredSignedData(t *testing.T) {
	f := newMissingSignerFixture(t)
	// Uncompressed, so the literal text can be altered in place.
	sign := exec.Command(f.sender.Bin(), "--homedir", f.senderHome, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--compress-algo", "none", "--local-user", f.senderFpr, "--sign")
	sign.Stdin = strings.NewReader("hello-world")
	signed, err := sign.Output()
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	altered := bytes.Replace(signed, []byte("hello-world"), []byte("jello-world"), 1)
	if bytes.Equal(altered, signed) {
		t.Fatal("plaintext not found in signed data")
	}

	decrypted, err := f.sender.Run(context.Background(), DecryptCommand().WithStdin(bytes.NewReader(altered)))
	if err != nil {
		t.Fatal(err)
	}
	if DecryptSucceeded(decrypted) {
		t.Fatalf("altered signed data accepted: exit=%d status=%+v", decrypted.ExitCode, decrypted.Status)
	}
	if sigs := ParseSignatures(decrypted.Status); len(sigs) != 1 || sigs[0].Outcome != SigBad {
		t.Errorf("signatures = %+v, want one bad", sigs)
	}
}

func TestVerifyUnknownKeyReportsERRSIG(t *testing.T) {
	peer, peerHome := newTestRunner(t)
	peerFpr := gpgtest.GenerateKey(t, peer.Bin(), peerHome, "Stranger <stranger@example.org>")
	signature := signDetachedExternally(t, peer.Bin(), peerHome, peerFpr, []byte("doc"))
	runner, _ := newTestRunner(t) // does not know the peer's key
	docPath := testFile(t, "doc", []byte("doc"))
	sigPath := testFile(t, "doc.sig", signature)

	result, err := runner.Run(context.Background(), VerifyCommand(sigPath, docPath))
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode == 0 {
		t.Fatalf("verification without the key succeeded: exit=%d", result.ExitCode)
	}
	signatures := ParseSignatures(result.Status)
	if len(signatures) != 1 || signatures[0].Outcome != SigError || !signatures[0].ErrNoPubKey {
		t.Fatalf("signatures = %+v, want one ERRSIG no-public-key", signatures)
	}
	if want := peerFpr[len(peerFpr)-16:]; signatures[0].KeyID != want {
		t.Errorf("key id = %q, want %q", signatures[0].KeyID, want)
	}
}

func TestParseSignaturesGroupsLines(t *testing.T) {
	statuses := ParseStatus([]byte(
		"[GNUPG:] NEWSIG\n" +
			"[GNUPG:] GOODSIG ABCDEF0123456789 Alice <alice@example.org>\n" +
			"[GNUPG:] VALIDSIG " + strings.Repeat("A", 40) + " 2026-11-10 1778714400\n" +
			"[GNUPG:] TRUST_FULLY\n" +
			"[GNUPG:] NEWSIG " + strings.Repeat("C", 16) + "\n" +
			"[GNUPG:] ERRSIG " + strings.Repeat("C", 16) + " 22 18 1 1778714400 9 " + strings.Repeat("C", 40) + "\n" +
			"[GNUPG:] NEWSIG\n" +
			"[GNUPG:] BADSIG DEADBEEFDEADBEEF Mallory \x1b[31minjected\x1b[0m\n"))

	signatures := ParseSignatures(statuses)

	if len(signatures) != 3 {
		t.Fatalf("got %d signatures, want 3: %+v", len(signatures), signatures)
	}
	first := signatures[0]
	if first.KeyID != "ABCDEF0123456789" || first.UserID != "Alice <alice@example.org>" || first.Outcome != SigGood {
		t.Errorf("first = %+v", first)
	}
	if first.Fingerprint != strings.Repeat("A", 40) || first.Created != "2026-11-10" || first.TrustKeyword != "TRUST_FULLY" {
		t.Errorf("first validsig fields = %+v", first)
	}
	second := signatures[1]
	if second.Outcome != SigError || !second.ErrNoPubKey || second.KeyID != strings.Repeat("C", 16) {
		t.Errorf("second = %+v", second)
	}
	if second.Fingerprint != strings.Repeat("C", 40) {
		t.Errorf("second fingerprint = %q, want the ERRSIG argument", second.Fingerprint)
	}
	third := signatures[2]
	if third.Outcome != SigBad || !strings.Contains(third.UserID, "Mallory") {
		t.Errorf("third = %+v", third)
	}
}

func TestParseSignaturesWithoutNEWSIG(t *testing.T) {
	statuses := ParseStatus([]byte(
		"[GNUPG:] GOODSIG AAAABBBBCCCCDDDD Bob <bob@example.org>\n" +
			"[GNUPG:] TRUST_MARGINAL\n"))

	signatures := ParseSignatures(statuses)

	if len(signatures) != 1 || signatures[0].KeyID != "AAAABBBBCCCCDDDD" || signatures[0].TrustKeyword != "TRUST_MARGINAL" {
		t.Errorf("signatures = %+v", signatures)
	}
}

func TestDetectArmor(t *testing.T) {
	cases := map[string]ArmorKind{
		"-----BEGIN PGP MESSAGE-----\n\nabc\n":                 ArmorMessage,
		"leading note\n-----BEGIN PGP SIGNATURE-----\n\nabc\n": ArmorSignature,
		"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n":   ArmorSignedMessage,
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\n":               ArmorPublicKey,
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\n":              ArmorPrivateKey,
		"not armor at all":                  ArmorNone,
		"\x85\x02\x0c\x03\x9f\x08binary":    ArmorNone,
		"-----BEGIN PGP WEIRD THING-----\n": ArmorNone,
	}
	for data, want := range cases {
		if got := DetectArmor([]byte(data)); got != want {
			t.Errorf("DetectArmor(%q) = %v, want %v", data, got, want)
		}
	}
}

func testFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signDetachedExternally(t *testing.T, bin, home, fpr string, data []byte) []byte {
	t.Helper()
	sign := exec.Command(bin, "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--status-fd", "2", "--local-user", fpr, "--detach-sign")
	sign.Stdin = bytes.NewReader(data)
	var status bytes.Buffer
	sign.Stderr = &status
	signature, err := sign.Output()
	if err != nil {
		t.Fatalf("external detached sign: %v", err)
	}
	if !bytes.Contains(status.Bytes(), []byte("SIG_CREATED")) {
		t.Fatalf("no SIG_CREATED in %q", status.String())
	}
	return signature
}
