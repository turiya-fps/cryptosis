package gpg

import (
	"fmt"
	"strconv"
	"strings"
)

// QuickGenerateKeyCommand creates a primary key plus default encryption
// subkey for uid. algo is a gpg key-algo name ("future-default", "default");
// expiry is gpg's relative form ("2y") or "never".
func QuickGenerateKeyCommand(uid, algo, expiry string) Command {
	return Command{
		label:    "Generate key",
		options:  []string{"--quick-generate-key"},
		operands: []string{uid, algo, "default", expiry},
	}
}

// ExportCommand exports the given keys (by fingerprint), armored or binary,
// secret keys when secret is set. dropSubkeys names subkeys (by fingerprint)
// to leave out of the export, such as Kyber subkeys that gpg 2.2 cannot
// import; each must be a fingerprint, since it becomes part of a filter
// expression.
func ExportCommand(fprs []string, secret, armor bool, dropSubkeys []string) (Command, error) {
	option := "--export"
	label := "Export public key"
	if secret {
		option = "--export-secret-keys"
		label = "Export secret key"
	}
	options := []string{option}
	if armor {
		options = append(options, "--armor")
	}
	if len(dropSubkeys) > 0 {
		terms := make([]string, 0, len(dropSubkeys))
		for _, fpr := range dropSubkeys {
			if !IsFingerprint(fpr) {
				return Command{}, fmt.Errorf("export: subkey %q to leave out is not a fingerprint", fpr)
			}
			terms = append(terms, "fpr="+fpr)
		}
		options = append(options, "--export-filter", "drop-subkey="+strings.Join(terms, " || "))
	}
	return Command{label: label, options: options, operands: fprs}, nil
}

// AddKyberSubkeyCommand adds a post-quantum (Kyber-768 + X25519) encryption
// subkey to the key fpr. expiry is gpg's relative form ("2y"), an ISO
// timestamp in UTC ("20281201T100000"), or "never".
// The fingerprint and the existing subkeys stay as they are.
func AddKyberSubkeyCommand(fpr, expiry string) Command {
	return Command{
		label:    "Add post-quantum subkey",
		options:  []string{"--quick-add-key"},
		operands: []string{fpr, "ky768_cv25519", "encr", expiry},
	}
}

// DeleteCommand deletes a key. withSecret deletes the secret key and its
// public part together (gpg refuses to delete the public part of a key whose
// secret key is still present).
func DeleteCommand(fpr string, withSecret bool) Command {
	option := "--delete-keys"
	label := "Delete public key"
	if withSecret {
		option = "--delete-secret-and-public-keys"
		label = "Delete secret and public key"
	}
	return Command{
		label:    label,
		options:  []string{"--yes", option},
		operands: []string{fpr},
	}
}

// QuickSetExpireCommand changes a primary key's expiry, or a single subkey's
// when subkeyFpr is set.
func QuickSetExpireCommand(fpr, expiry, subkeyFpr string) Command {
	label := "Set primary key expiration"
	operands := []string{fpr, expiry}
	if subkeyFpr != "" {
		label = "Set subkey expiration"
		operands = append(operands, subkeyFpr)
	}
	return Command{label: label, options: []string{"--quick-set-expire"}, operands: operands}
}

// QuickSetOwnertrustCommand sets ownertrust on gpg 2.4+ using the word form
// (--quick-set-ownertrust rejects numbers).
func QuickSetOwnertrustCommand(fpr string, trust Ownertrust) Command {
	return Command{
		label:    "Set owner trust",
		options:  []string{"--quick-set-ownertrust"},
		operands: []string{fpr, trust.Word()},
	}
}

// ImportOwnertrustCommand sets ownertrust on gpg 2.2/2.3 via the ownertrust
// file format ("FPR:N:") on stdin.
func ImportOwnertrustCommand(fpr string, trust Ownertrust) Command {
	return Command{
		label:   "Set owner trust",
		options: []string{"--import-ownertrust"},
		stdin:   strings.NewReader(fpr + ":" + strconv.Itoa(int(trust)) + ":\n"),
	}
}

// ImportPreviewCommand shows what --import would import without changing the
// keyring; the keys arrive as a --with-colons listing on stdout.
func ImportPreviewCommand() Command {
	return Command{
		label:   "Preview keys to import",
		options: []string{"--with-colons", "--import-options", "show-only", "--import"},
	}
}

// ImportCommand imports keys from stdin.
func ImportCommand() Command {
	return Command{label: "Import keys", options: []string{"--import"}}
}

// ImportPreviewKeepUIDCommand previews an import that keeps only user IDs
// whose email address matches email (used for WKD, where the draft requires
// clients to drop every other UID of a fetched key).
func ImportPreviewKeepUIDCommand(email string) Command {
	return Command{
		label:   "Preview keys to import",
		options: []string{"--with-colons", "--import-options", "show-only", "--import-filter", "keep-uid=mbox=" + email, "--import"},
	}
}

// ImportKeepUIDCommand imports keys from stdin keeping only user IDs whose
// email address matches email.
func ImportKeepUIDCommand(email string) Command {
	return Command{
		label:   "Import keys",
		options: []string{"--import-filter", "keep-uid=mbox=" + email, "--import"},
	}
}

// SendKeysCommand publishes the given public keys (by fingerprint) to the
// keyserver at url, via gpg's dirmngr.
func SendKeysCommand(fprs []string, url string) Command {
	return Command{
		label:    "Publish public key (send-keys)",
		options:  []string{"--keyserver", url, "--send-keys"},
		operands: fprs,
	}
}

// GenRevokeCommand writes an ASCII-armored revocation certificate for fpr to
// stdout. It runs without --batch (gpg refuses --gen-revoke in batch mode),
// answering gpg's prompts from the status stream; reasonCode is one of the
// Revoke* constants, description is an optional single line.
func GenRevokeCommand(fpr string, reasonCode int, description string) (Command, error) {
	answers, err := GenRevokeAnswers(reasonCode, description)
	if err != nil {
		return Command{}, err
	}
	return Command{
		label:    "Create revocation certificate",
		options:  []string{"--gen-revoke"},
		operands: []string{fpr},
		answers:  answers,
	}, nil
}

// EncryptTo is one --recipient for EncryptCommand: a primary key
// fingerprint, or a subkey fingerprint when Pinned (gpg then encrypts to
// exactly that subkey).
type EncryptTo struct {
	Fpr    string
	Pinned bool
}

// EncryptCommand encrypts (and optionally signs with signFpr) the data fed
// to stdin. trustAlways adds --trust-model always for this one invocation
// only, after the user confirmed encryption to unverified keys; the option
// stays visible in the command preview. requirePQ makes gpg refuse any
// recipient without a post-quantum subkey. armor selects armored output.
//
// Recipients must be fingerprints: a pin suffix ("!") on anything else would
// change what gpg matches.
func EncryptCommand(recipients []EncryptTo, signFpr string, trustAlways, requirePQ, armor bool) (Command, error) {
	options := []string{"--encrypt"}
	for _, recipient := range recipients {
		if !IsFingerprint(recipient.Fpr) {
			return Command{}, fmt.Errorf("encrypt: recipient %q is not a fingerprint", recipient.Fpr)
		}
		spec := recipient.Fpr
		if recipient.Pinned {
			spec += "!"
		}
		options = append(options, "--recipient", spec)
	}
	if signFpr != "" {
		options = append(options, "--sign", "--local-user", signFpr)
	}
	if trustAlways {
		options = append(options, "--trust-model", "always")
	}
	if requirePQ {
		options = append(options, "--require-pqc-encryption")
	}
	return Command{label: "Encrypt", options: append(options, armorOption(armor))}, nil
}

// DecryptCommand decrypts the data fed to stdin, writing plaintext to
// stdout. It handles encrypted files and inline-signed or encrypted+signed
// messages alike; any signature is reported on the status stream.
func DecryptCommand() Command {
	return Command{label: "Decrypt", options: []string{"--decrypt"}}
}

// SignMode selects the kind of signature SignCommand creates.
type SignMode int

const (
	// SignDetached writes a separate signature file, leaving the input untouched.
	SignDetached SignMode = iota
	// SignClearsign keeps the message readable and appends an ASCII signature.
	SignClearsign
	// SignInline wraps the input in an OpenPGP signed message.
	SignInline
)

// SignCommand signs the data fed to stdin with keyFpr (gpg's default signing
// key when empty), writing the result to stdout. Clearsign output is always
// ASCII; the other modes follow the armor flag.
func SignCommand(mode SignMode, keyFpr string, armor bool) Command {
	var options []string
	label := "Sign"
	switch mode {
	case SignDetached:
		options = []string{"--detach-sign"}
		label = "Create detached signature"
	case SignClearsign:
		options = []string{"--clearsign"}
		label = "Create cleartext signature"
	case SignInline:
		options = []string{"--sign"}
	}
	if keyFpr != "" {
		options = append(options, "--local-user", keyFpr)
	}
	if mode != SignClearsign {
		options = append(options, armorOption(armor))
	}
	return Command{label: label, options: options}
}

// VerifyCommand checks the detached signature in signatureFile against
// dataFile.
func VerifyCommand(signatureFile, dataFile string) Command {
	return Command{
		label:    "Verify",
		options:  []string{"--verify"},
		operands: []string{signatureFile, dataFile},
	}
}

func armorOption(armor bool) string {
	if armor {
		return "--armor"
	}
	return "--no-armor"
}

// VersionCommand prints gpg's version banner.
func VersionCommand() Command {
	return Command{label: "Show gpg version", options: []string{"--version"}}
}

// DumpOptionsCommand lists every option this gpg build understands.
func DumpOptionsCommand() Command {
	return Command{label: "List supported gpg options", options: []string{"--dump-options"}}
}

// ListKeysCommand lists public keys, or secret keys when secret is set, in colon format.
func ListKeysCommand(secret bool) Command {
	if secret {
		return Command{label: "List secret keys", options: append(listKeyOptions(), "--list-secret-keys")}
	}
	return Command{label: "List public keys", options: append(listKeyOptions(), "--list-keys")}
}

func listKeyOptions() []string {
	return []string{"--with-colons", "--with-fingerprint", "--with-subkey-fingerprint"}
}

// ExportOwnertrustCommand prints the trust database's ownertrust values
// ("FPR:N:" lines); unlike the colon listing it is exact on gpg 2.2.
func ExportOwnertrustCommand() Command {
	return Command{label: "Read owner trust", options: []string{"--export-ownertrust"}}
}
