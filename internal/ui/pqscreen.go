package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/gpg"
	"github.com/turiya-fps/cryptosis/internal/sanitize"
)

// pqExpiringWindow is how close to its expiry a Kyber subkey is flagged, and
// a new one offered (fixed: ANALYSIS U4).
const pqExpiringWindow = 30 * 24 * time.Hour

// pqUpgradeText is shown when gpg isn't PQ-capable. It is dated because
// distribution packaging changes.
const pqUpgradeText = `Post-quantum encryption needs gpg 2.5.14 or newer, built with Kyber (as of 2026-12):
  macOS: brew upgrade gnupg. GPG Suite ships gpg 2.2: switch to Homebrew gnupg.
  Alpine: packaged in edge.
  Debian, Ubuntu, Fedora, Arch: no 2.5 package yet. Build from the signed source on gnupg.org, or wait.
Passphrase (symmetric) encryption uses AES-256, which already resists quantum attacks.`

// pqSubkeyState is the state of an own key's Kyber subkey on the gpg &
// post-quantum screen.
type pqSubkeyState int

const (
	pqSubkeyNone      pqSubkeyState = iota
	pqSubkeyValid                   // usable, and not expiring within pqExpiringWindow
	pqSubkeyExpiring                // usable, expiring within pqExpiringWindow
	pqSubkeyExpired                 // newest Kyber subkey, none usable
	pqSubkeyRevoked                 // newest Kyber subkey, none usable
	pqSubkeyUnusable                // newest Kyber subkey, none usable: invalid or disabled
	pqSubkeyUnchecked               // a Kyber subkey this gpg can't check
)

// pqSubkeyStatus is the Kyber subkey state of one key, with the expiry of
// the usable subkey.
type pqSubkeyStatus struct {
	state   pqSubkeyState
	expires time.Time
}

// postQuantumSubkeyStatus reports the usable Kyber subkey of key, the one
// encryption pins; with none usable, the newest Kyber subkey's state. A gpg
// that isn't PQ-capable can't check revocation, so there a Kyber subkey is
// unchecked, by the same rule as the recipient badge.
func postQuantumSubkeyStatus(key gpg.Key, now time.Time, pqCapable bool) pqSubkeyStatus {
	if !pqCapable {
		if state, _ := classifyPostQuantum(key, now, false); state == pqNeedsUpgrade {
			return pqSubkeyStatus{state: pqSubkeyUnchecked}
		}
		return pqSubkeyStatus{state: pqSubkeyNone}
	}
	if sub, ok := key.PostQuantumSubkey(now); ok {
		state := pqSubkeyValid
		if !sub.Expires.IsZero() && sub.Expires.Sub(now) <= pqExpiringWindow {
			state = pqSubkeyExpiring
		}
		return pqSubkeyStatus{state: state, expires: sub.Expires}
	}
	newest, found := newestPostQuantumSubkey(key)
	switch {
	case !found:
		return pqSubkeyStatus{state: pqSubkeyNone}
	case newest.Validity == "r":
		return pqSubkeyStatus{state: pqSubkeyRevoked}
	case newest.Validity == "e" || (!newest.Expires.IsZero() && now.After(newest.Expires)):
		return pqSubkeyStatus{state: pqSubkeyExpired}
	default:
		return pqSubkeyStatus{state: pqSubkeyUnusable}
	}
}

func newestPostQuantumSubkey(key gpg.Key) (gpg.KeyMaterial, bool) {
	var newest gpg.KeyMaterial
	found := false
	for _, sub := range key.Subkeys {
		if sub.IsPostQuantum() && (!found || !sub.Created.Before(newest.Created)) {
			newest, found = sub, true
		}
	}
	return newest, found
}

func (s pqSubkeyStatus) label() string {
	switch s.state {
	case pqSubkeyValid:
		if s.expires.IsZero() {
			return "PQ subkey valid, no expiry"
		}
		return "PQ subkey valid until " + s.expires.Format(dateLayout)
	case pqSubkeyExpiring:
		return "PQ subkey expires " + s.expires.Format(dateLayout) + " (within 30 days)"
	case pqSubkeyExpired:
		return "PQ subkey expired"
	case pqSubkeyRevoked:
		return "PQ subkey revoked"
	case pqSubkeyUnusable:
		return "PQ subkey unusable"
	case pqSubkeyUnchecked:
		return "PQ subkey: upgrade gpg to check"
	default:
		return "no PQ subkey"
	}
}

// postQuantumCapability says whether gpg can encrypt post-quantum and, when
// not, which half of the capability rule fails.
func postQuantumCapability(info gpg.Info) string {
	switch {
	case info.Capabilities.PostQuantum:
		return "yes"
	case !info.Version.AtLeast(gpg.PQMinVersion):
		return fmt.Sprintf("no (gpg %s is older than %s)", info.Version, gpg.PQMinVersion)
	default:
		return "no (this gpg build has no Kyber)"
	}
}

// renderPostQuantumStatus writes the gpg & post-quantum screen: the gpg in
// use, whether it can encrypt post-quantum, the Kyber subkey state of each
// own key and, when gpg can't, how to upgrade.
func renderPostQuantumStatus(w io.Writer, info gpg.Info, ring *keyring, now time.Time) {
	fmt.Fprintf(w, "gpg: %s (%s)\nPost-quantum: %s\n\n", sanitize.Line(info.Bin), info.Version, postQuantumCapability(info))
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	own := 0
	for _, key := range ring.keys {
		if !ring.hasSecret[key.Fingerprint] {
			continue
		}
		own++
		status := postQuantumSubkeyStatus(key, now, info.Capabilities.PostQuantum)
		fmt.Fprintf(table, "  %s\t%s\t%s\n", truncateRunes(primaryUserID(key), tableUserIDRunes), key.KeyID, status.label())
	}
	if own == 0 {
		fmt.Fprintln(w, "No secret keys.")
	}
	_ = table.Flush() // writes to the terminal or a buffer; nothing to recover
	if !info.Capabilities.PostQuantum {
		fmt.Fprintf(w, "\n%s\n", pqUpgradeText)
	}
}

// pqKeyAction is an action on one own key from the gpg & post-quantum screen.
type pqKeyAction int

const (
	pqActionAddSubkey pqKeyAction = iota
	pqActionRepublish
	pqActionBack
)

// postQuantumKeyActions lists the screen's actions for an own key whose Kyber
// subkey is in state. A new Kyber subkey is offered when the key has none
// valid or it expires soon, on a usable primary only: gpg adds a subkey to an
// expired key, already expired. Re-publishing spreads a Kyber subkey, or its
// revocation, to keyservers that keep it.
func postQuantumKeyActions(key gpg.Key, state pqSubkeyState, pqCapable bool, now time.Time) []huh.Option[pqKeyAction] {
	var options []huh.Option[pqKeyAction]
	if !pqCapable {
		return append(options, huh.NewOption("Back", pqActionBack))
	}
	if state != pqSubkeyValid && key.IsUsableAt(now) {
		options = append(options, huh.NewOption("Add post-quantum subkey", pqActionAddSubkey))
	}
	if state != pqSubkeyNone {
		options = append(options, huh.NewOption("Re-publish the key", pqActionRepublish))
	}
	return append(options, huh.NewOption("Back", pqActionBack))
}

// pqScreenVersion is the screen's choice to show gpg --version output; the
// other choices are own key fingerprints, or "" for Back.
const pqScreenVersion = "version"

// runPostQuantum is the gpg & post-quantum screen: the status, then a choice
// of an own key to act on, or the gpg --version output.
func (a *App) runPostQuantum(ctx context.Context) error {
	for {
		a.printHeading("gpg & post-quantum")
		ring, err := a.loadKeyring(ctx)
		if err != nil {
			return err
		}
		now := time.Now()
		a.blankLine()
		renderPostQuantumStatus(a.out, a.GPG, ring, now)
		choice, err := a.choosePostQuantumTarget(ring)
		if err != nil || choice == "" {
			return ignoreAbort(err)
		}
		if choice == pqScreenVersion {
			a.printHeading("gpg --version")
			err = a.showGPGVersion(ctx)
		} else if key, found := ring.find(choice); found {
			err = a.runPostQuantumKeyAction(ctx, key, now)
		}
		if err != nil && !errors.Is(err, errGPGFailed) {
			a.printError(err)
		}
	}
}

func (a *App) choosePostQuantumTarget(ring *keyring) (string, error) {
	var options []huh.Option[string]
	for _, key := range ring.keys {
		if ring.hasSecret[key.Fingerprint] {
			options = append(options, huh.NewOption(keyPickerLabel(key, false), key.Fingerprint))
		}
	}
	options = append(options,
		huh.NewOption("Show gpg --version output", pqScreenVersion),
		huh.NewOption("Back", ""),
	)
	var choice string
	picker := huh.NewSelect[string]().Title("gpg & post-quantum").Options(options...).Height(min(len(options)+2, 15)).Value(&choice)
	err := a.newForm(huh.NewGroup(picker)).Run()
	return choice, err
}

func (a *App) runPostQuantumKeyAction(ctx context.Context, key gpg.Key, now time.Time) error {
	pqCapable := a.GPG.Capabilities.PostQuantum
	status := postQuantumSubkeyStatus(key, now, pqCapable)
	var action pqKeyAction
	menu := huh.NewSelect[pqKeyAction]().
		Title(keyPickerLabel(key, false) + ": " + status.label()).
		Options(postQuantumKeyActions(key, status.state, pqCapable, now)...).
		Value(&action)
	if err := a.newForm(huh.NewGroup(menu)).Run(); err != nil {
		return ignoreAbort(err)
	}
	switch action {
	case pqActionAddSubkey:
		a.printHeading("Add post-quantum subkey")
		return a.addPostQuantumSubkey(ctx, key)
	case pqActionRepublish:
		a.printHeading("Re-publish the key")
		return a.publishKeyFpr(ctx, key.Fingerprint)
	default:
		return nil
	}
}
