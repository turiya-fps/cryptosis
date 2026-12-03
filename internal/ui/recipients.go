package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/gpg"
	"github.com/turiya-fps/cryptosis/internal/sanitize"
)

// recipientStatus classifies a public key as an encryption recipient.
type recipientStatus int

const (
	recipientOK         recipientStatus = iota
	recipientUnverified                 // gpg would refuse without --trust-model always
	recipientBlocked                    // never selectable: expired, revoked, or unusable
)

// pqState says whether encryption to a recipient can be post-quantum.
type pqState int

const (
	pqNone         pqState = iota // no Kyber subkey that could be used
	pqReady                       // a usable Kyber subkey, and gpg can use it
	pqNeedsUpgrade                // a Kyber subkey this gpg cannot use or check (2.4 hides revocation)
	pqLapsed                      // only expired, revoked or invalid Kyber subkeys: classical
)

// recipient is one candidate key for encryption.
type recipient struct {
	key      gpg.Key
	status   recipientStatus
	reason   string // why the key is blocked, when it is
	pq       pqState
	pqSubkey string // the Kyber subkey to pin when pq is pqReady
}

// classifyRecipient applies the encryption policy: keys that are expired,
// revoked, disabled or have no usable encryption key are never offered;
// keys whose validity gpg cannot establish ("-", q, n, o) are unverified and
// need the allow-unverified-recipients setting plus a per-operation confirm.
func classifyRecipient(key gpg.Key, now time.Time) recipient {
	entry := recipient{key: key}
	blocked := func(reason string) recipient {
		entry.status = recipientBlocked
		entry.reason = reason
		return entry
	}
	switch key.Validity {
	case "r":
		return blocked("revoked")
	case "e":
		return blocked("expired")
	case "d":
		return blocked("disabled")
	case "i":
		return blocked("invalid")
	}
	if !key.Expires.IsZero() && now.After(key.Expires) {
		return blocked("expired")
	}
	if !key.HasUsableEncryptionKey(now) {
		return blocked("no usable encryption (sub)key")
	}
	switch key.Validity {
	case "m", "f", "u":
		entry.status = recipientOK
	default: // "-", "q", "n", "o" and anything unrecognized
		entry.status = recipientUnverified
	}
	return entry
}

// classifyPostQuantum decides whether encryption to key can use one of its
// Kyber subkeys, and which. gpg versions without Kyber support list Kyber
// subkeys as invalid and does not show their revocation, so there the
// invalid flag is ignored and only expiry counts: whether the subkey is
// usable is known only after upgrading gpg.
func classifyPostQuantum(key gpg.Key, now time.Time, pqCapable bool) (pqState, string) {
	if pqCapable {
		if subkey, ok := key.PostQuantumSubkey(now); ok {
			return pqReady, subkey.Fingerprint
		}
		if slices.ContainsFunc(key.Subkeys, gpg.KeyMaterial.IsPostQuantum) {
			return pqLapsed, ""
		}
		return pqNone, ""
	}
	unparsed := key
	unparsed.Subkeys = slices.Clone(key.Subkeys)
	for i, sub := range unparsed.Subkeys {
		if sub.IsPostQuantum() && sub.Validity == "i" {
			unparsed.Subkeys[i].Validity = ""
		}
	}
	if _, ok := unparsed.PostQuantumSubkey(now); ok {
		return pqNeedsUpgrade, ""
	}
	return pqNone, ""
}

// weakAlgoNote tags weak algorithms in the picker (analysis: warn on weak keys).
func weakAlgoNote(key gpg.Key) string {
	isWeakRSA := strings.HasPrefix(key.AlgoName(), "RSA") && key.Length < 3072
	if key.Algo == 17 || key.Algo == 16 || isWeakRSA { // DSA, Elgamal
		return " [weak: " + sanitize.Line(key.AlgoName()) + "]"
	}
	return ""
}

// encryptionRequest is a resolved recipient set ready for one EncryptCommand.
type encryptionRequest struct {
	chosen      []recipient
	trustAlways bool // an unverified recipient was explicitly allowed
	requirePQ   bool // every recipient passed checkPostQuantumPolicy with the setting on
}

// encryptTargets pins each recipient's Kyber subkey when it is ready, so gpg
// uses it even when a classical subkey is newer; other recipients are named
// by primary fingerprint and gpg picks their subkey.
func encryptTargets(chosen []recipient) []gpg.EncryptTo {
	targets := make([]gpg.EncryptTo, 0, len(chosen))
	for _, entry := range chosen {
		if entry.pq == pqReady {
			targets = append(targets, gpg.EncryptTo{Fpr: entry.pqSubkey, Pinned: true})
			continue
		}
		targets = append(targets, gpg.EncryptTo{Fpr: entry.key.Fingerprint})
	}
	return targets
}

// chooseRecipients lets the user select recipients under the encryption
// policy. ok is false when nothing will be encrypted (cancel or refusal).
func (a *App) chooseRecipients(ctx context.Context) (encryptionRequest, bool, error) {
	ring, err := a.loadKeyring(ctx)
	if err != nil {
		return encryptionRequest{}, false, err
	}
	now := time.Now()
	var selectable []recipient
	for _, key := range ring.keys {
		entry := classifyRecipient(key, now)
		entry.pq, entry.pqSubkey = classifyPostQuantum(key, now, a.GPG.Capabilities.PostQuantum)
		if entry.status == recipientBlocked {
			fmt.Fprintf(a.out, "Skipping %s (%s): %s\n",
				key.KeyID, truncateRunes(primaryUserID(key), tableUserIDRunes), entry.reason)
			continue
		}
		selectable = append(selectable, entry)
	}
	if len(selectable) == 0 {
		fmt.Fprintln(a.out, "No usable encryption keys in the keyring.")
		return encryptionRequest{}, false, nil
	}

	chosen, err := a.pickRecipients(selectable)
	if err != nil || len(chosen) == 0 {
		return encryptionRequest{}, false, ignoreAbort(err)
	}
	if !a.checkPostQuantumPolicy(chosen) {
		return encryptionRequest{}, false, nil
	}
	request, ok, err := a.resolveUnverified(chosen)
	request.requirePQ = ok && a.Config.RequirePostQuantumRecipients
	return request, ok, err
}

func (a *App) pickRecipients(candidates []recipient) ([]recipient, error) {
	byFingerprint := make(map[string]recipient, len(candidates))
	options := make([]huh.Option[string], 0, len(candidates))
	for _, entry := range candidates {
		byFingerprint[entry.key.Fingerprint] = entry
		options = append(options, huh.NewOption(recipientLabel(entry), entry.key.Fingerprint))
	}
	var selectedFprs []string
	if err := a.newForm(huh.NewGroup(newRecipientPicker(options, &selectedFprs))).Run(); err != nil {
		return nil, err
	}
	selected := make([]recipient, 0, len(selectedFprs))
	for _, fpr := range selectedFprs {
		selected = append(selected, byFingerprint[fpr])
	}
	return selected, nil
}

// errNoRecipient keeps Enter on an unmarked picker from silently cancelling:
// Enter submits the marked keys, not the highlighted one.
var errNoRecipient = errors.New("mark at least one key with space or x (Ctrl-C to cancel)")

func newRecipientPicker(options []huh.Option[string], selected *[]string) *huh.MultiSelect[string] {
	return huh.NewMultiSelect[string]().
		Title("Recipients (space to mark, / to filter)").
		Options(options...).
		Height(min(len(options)+4, 15)).
		Validate(func(fprs []string) error {
			if len(fprs) == 0 {
				return errNoRecipient
			}
			return nil
		}).
		Value(selected)
}

func recipientLabel(entry recipient) string {
	key := entry.key
	label := truncateRunes(primaryUserID(key), pickerUserIDRunes) + "  " + key.KeyID
	if entry.status == recipientUnverified {
		label += "  [unverified]"
	}
	switch entry.pq {
	case pqReady:
		label += "  [PQ]"
	case pqNeedsUpgrade:
		label += "  [PQ subkey: upgrade gpg to check]"
	}
	label += weakAlgoNote(key)
	return label
}

// resolveUnverified enforces the unverified-recipient policy: refuse (with a
// pointer to the setting), or confirm and mark the command for
// --trust-model always.
func (a *App) resolveUnverified(chosen []recipient) (encryptionRequest, bool, error) {
	request := encryptionRequest{chosen: chosen}
	var unverified []recipient
	for _, entry := range chosen {
		if entry.status == recipientUnverified {
			unverified = append(unverified, entry)
		}
	}
	if len(unverified) == 0 {
		return request, true, nil
	}

	fmt.Fprintln(a.out, "You selected keys gpg has no assurance about:")
	for _, entry := range unverified {
		fmt.Fprintf(a.out, "  %s  %s\n", entry.key.KeyID, truncateRunes(primaryUserID(entry.key), pickerUserIDRunes))
	}
	if !a.Config.AllowUnverifiedRecipients {
		fmt.Fprintln(a.out, "Refusing: an unverified key may belong to someone else.")
		fmt.Fprintln(a.out, "To encrypt anyway, enable Settings → Allow unverified recipients, then confirm per operation.")
		return encryptionRequest{}, false, nil
	}
	confirmed, err := a.askConfirm("Encrypt to these unverified keys anyway? (--trust-model always)", false)
	if err != nil || !confirmed {
		fmt.Fprintln(a.out, "Cancelled.")
		return encryptionRequest{}, false, ignoreAbort(err)
	}
	request.trustAlways = true
	return request, true, nil
}

// postQuantumSummary says which recipients get post-quantum encryption and
// which get classical, so a fallback is never silent. It is empty when
// post-quantum does not apply: gpg cannot use it and no recipient has a
// Kyber subkey.
func postQuantumSummary(chosen []recipient, pqCapable bool) string {
	var pq, classical, lapsed, upgrade []string
	for _, entry := range chosen {
		name := truncateRunes(primaryUserID(entry.key), tableUserIDRunes)
		switch entry.pq {
		case pqReady:
			pq = append(pq, name)
			continue
		case pqLapsed:
			lapsed = append(lapsed, name)
		case pqNeedsUpgrade:
			upgrade = append(upgrade, name)
		}
		classical = append(classical, name)
	}
	if !pqCapable && len(upgrade) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Post-quantum: %s  ·  Classical: %s\n", listOrNone(pq), listOrNone(classical))
	for _, name := range lapsed {
		fmt.Fprintf(&b, "  %s: post-quantum subkey expired or revoked; falls back to classical.\n", name)
	}
	if len(upgrade) > 0 {
		fmt.Fprintf(&b, "  Post-quantum subkey this gpg can't check (needs %s or newer): %s\n", gpg.PQMinVersion, strings.Join(upgrade, ", "))
	}
	return b.String()
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// pqStatusPointer names the screen that explains post-quantum support.
const pqStatusPointer = "See the main menu's gpg & post-quantum, or turn the setting off."

// checkPostQuantumPolicy applies Settings → Require post-quantum recipients:
// with it on, encryption is refused unless gpg can encrypt post-quantum and
// every chosen recipient has a Kyber subkey ready to use. gpg enforces the
// same through --require-pqc-encryption; refusing here names the reason.
func (a *App) checkPostQuantumPolicy(chosen []recipient) bool {
	if !a.Config.RequirePostQuantumRecipients {
		return true
	}
	const refusing = "Refusing: Settings → Require post-quantum recipients is on"
	if !a.GPG.Capabilities.PostQuantum {
		fmt.Fprintf(a.out, "%s, but gpg %s cannot encrypt post-quantum (needs %s or newer, built with Kyber).\n%s\n",
			refusing, a.GPG.Version, gpg.PQMinVersion, pqStatusPointer)
		return false
	}
	var notReady []recipient
	for _, entry := range chosen {
		if entry.pq != pqReady {
			notReady = append(notReady, entry)
		}
	}
	if len(notReady) == 0 {
		return true
	}
	fmt.Fprintf(a.out, "%s, and these recipients have no usable post-quantum subkey:\n", refusing)
	for _, entry := range notReady {
		reason := "no post-quantum subkey"
		if entry.pq == pqLapsed {
			reason = "post-quantum subkey expired or revoked"
		}
		fmt.Fprintf(a.out, "  %s  %s  (%s)\n", sanitize.Line(entry.key.KeyID),
			truncateRunes(primaryUserID(entry.key), pickerUserIDRunes), reason)
	}
	fmt.Fprintln(a.out, pqStatusPointer)
	return false
}

// pickSigningKey returns the fingerprint to sign with: the configured default
// signing key when set, otherwise the user's choice ("" = gpg's default).
// errBack cancels the whole operation.
func (a *App) pickSigningKey(ctx context.Context) (string, error) {
	if a.Config.DefaultSigningKey != "" {
		return a.Config.DefaultSigningKey, nil
	}
	ring, err := a.loadKeyring(ctx)
	if err != nil {
		return "", err
	}
	const backValue = "back"
	options := []huh.Option[string]{huh.NewOption("gpg's default key", "")}
	for _, key := range ring.keys {
		if !ring.hasSecret[key.Fingerprint] {
			continue
		}
		options = append(options, huh.NewOption(keyPickerLabel(key, true), key.Fingerprint))
	}
	options = append(options, huh.NewOption("Back", backValue))

	var fpr string
	menu := huh.NewSelect[string]().Title("Sign with").Options(options...).Height(min(len(options)+2, 15)).Value(&fpr)
	if err := a.newForm(huh.NewGroup(menu)).Run(); err != nil {
		return "", err
	}
	if fpr == backValue {
		return "", errBack
	}
	return fpr, nil
}

// askSignKey confirms optional signing and resolves the signing key; empty
// fpr with ok=false means "do not sign", errBack cancels the operation.
func (a *App) askSignKey(ctx context.Context, title string) (signFpr string, sign bool, err error) {
	sign, err = a.askConfirm(title, false)
	if err != nil || !sign {
		return "", false, ignoreAbort(err)
	}
	signFpr, err = a.pickSigningKey(ctx)
	if errors.Is(err, errBack) {
		return "", false, nil
	}
	return signFpr, true, err
}
