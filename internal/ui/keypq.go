package ui

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

const (
	pqRestoreNote         = "This key has a post-quantum subkey: restore it on gpg 2.5.14+; gpg 2.4 loses the subkey and gpg 2.2 can't import the key."
	gpg22ImportNote       = "gpg 2.2 can't import keys with a post-quantum subkey, so give contacts on gpg 2.2 a compatible export (Export public key)."
	importNewerFormatHint = "This key probably has a post-quantum subkey, which your gpg can't read. Ask its owner for a compatible export, or upgrade gpg."
	keysOpenPGPStripsNote = "keys.openpgp.org removes post-quantum subkeys: publishing there updates only the classical key, so senders need the post-quantum subkey from an export or WKD."
	keyserverGPG22Note    = "Contacts on gpg 2.2 who fetch this key from a keyserver will fail to import it."
)

// keysOpenPGPHost strips Kyber subkeys on upload (ANALYSIS U1, verified
// 2026-12-07). Matched exactly: other keyservers are untested.
const keysOpenPGPHost = "keys.openpgp.org"

// secretExportWarningFor is the warning shown before exporting key's secret
// key, with a restore note when the key has a Kyber subkey.
func secretExportWarningFor(key gpg.Key) string {
	if !slices.ContainsFunc(key.Subkeys, gpg.KeyMaterial.IsPostQuantum) {
		return secretExportWarning
	}
	return secretExportWarning + "\n" + pqRestoreNote
}

// postQuantumSubkeyFprs lists every Kyber subkey of key, whatever its state:
// gpg 2.2 can't import a key holding any of them, so a compatible export
// leaves out all of them.
func postQuantumSubkeyFprs(key gpg.Key) []string {
	var fprs []string
	for _, sub := range key.Subkeys {
		if sub.IsPostQuantum() {
			fprs = append(fprs, sub.Fingerprint)
		}
	}
	return fprs
}

// kyberSubkeyExpiry is the expiry for a new Kyber subkey of key: with
// matchPrimary (Settings: New encryption subkey expiry), the primary's exact
// expiry as a UTC ISO timestamp, which gpg accepts; otherwise "never", as gpg
// leaves new encryption subkeys.
func kyberSubkeyExpiry(key gpg.Key, matchPrimary bool) string {
	if !matchPrimary || key.Expires.IsZero() {
		return "never"
	}
	return key.Expires.UTC().Format("20060102T150405")
}

// waitPastNewestSubkey returns once the clock has left the creation second of
// key's newest key material, so a subkey added next is strictly newer: gpg
// 2.5 encrypts to the newest encryption subkey, and on a tie cv25519 wins.
func waitPastNewestSubkey(ctx context.Context, key gpg.Key) error {
	newest := key.Created
	for _, sub := range key.Subkeys {
		if sub.Created.After(newest) {
			newest = sub.Created
		}
	}
	wait := time.Until(newest.Truncate(time.Second).Add(time.Second))
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// addKyberSubkey adds a Kyber subkey to the key fpr once it is the newest
// subkey gpg would create, with the expiry kyberSubkeyExpiry picks. ran is
// false when the user declined.
func (a *App) addKyberSubkey(ctx context.Context, fpr string, run runFunc) (ran bool, err error) {
	ring, err := a.loadKeyring(ctx)
	if err != nil {
		return false, err
	}
	key, found := ring.find(fpr)
	if !found {
		return false, fmt.Errorf("key %s not found in keyring", fpr)
	}
	if err := waitPastNewestSubkey(ctx, key); err != nil {
		return false, err
	}
	return run(ctx, gpg.AddKyberSubkeyCommand(fpr, kyberSubkeyExpiry(key, a.Config.SubkeyExpiryMatchesPrimary)))
}

// addPostQuantumSubkey is the key action that adds a Kyber subkey to an own
// key, then offers to publish the updated key.
func (a *App) addPostQuantumSubkey(ctx context.Context, key gpg.Key) error {
	fmt.Fprintln(a.out, "\nThis adds a post-quantum encryption subkey, which senders on gpg 2.5.14+ use. "+gpg22ImportNote)
	ran, err := a.addKyberSubkey(ctx, key.Fingerprint, a.confirmMutation)
	if err != nil || !ran {
		return err
	}
	fmt.Fprintln(a.out, "\nSenders only use the new subkey once they have the updated key.")
	publish, err := a.askConfirm("Publish the updated key now?", false)
	if err != nil || !publish {
		return ignoreAbort(err)
	}
	return a.publishKeyFpr(ctx, key.Fingerprint)
}

// postQuantumPublishNote is shown before publishing key to keyserver when
// key has a Kyber subkey, in any state: a revocation spreads too.
func postQuantumPublishNote(key gpg.Key, keyserver string) string {
	if !slices.ContainsFunc(key.Subkeys, gpg.KeyMaterial.IsPostQuantum) {
		return ""
	}
	if parsed, err := url.Parse(keyserver); err == nil && strings.EqualFold(parsed.Hostname(), keysOpenPGPHost) {
		return keysOpenPGPStripsNote
	}
	return keyserverGPG22Note
}

// askCompatibleExport asks whether to leave key's Kyber subkeys out of a
// public export, for contacts on gpg 2.2, and returns the subkeys to drop.
// Keys without one export as they are, without asking.
func (a *App) askCompatibleExport(key gpg.Key) ([]string, error) {
	drop := postQuantumSubkeyFprs(key)
	if len(drop) == 0 {
		return nil, nil
	}
	compatible, err := a.askConfirm("Leave out the post-quantum subkey (for contacts on gpg 2.2)?", false)
	if err != nil || !compatible {
		return nil, err
	}
	return drop, nil
}
