package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"charm.land/huh/v2"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

type keysMenuItem int

const (
	keysList keysMenuItem = iota
	keysGenerate
	keysImport
	keysBack
)

type keyAction int

const (
	actionShowPublic keyAction = iota
	actionExportPublic
	actionExportSecret
	actionSetExpiry
	actionAddPQSubkey
	actionSetOwnertrust
	actionGenRevoke
	actionDelete
	actionBack
)

// errGPGFailed marks a gpg run whose failure was already printed.
var errGPGFailed = errors.New("gpg command failed")

func (a *App) runKeys(ctx context.Context) error {
	for {
		choice, err := a.chooseKeysMenu()
		if errors.Is(err, huh.ErrUserAborted) || choice == keysBack {
			return nil
		}
		if err != nil {
			return err
		}
		if err := a.dispatchKeys(ctx, choice); err != nil && !errors.Is(err, errGPGFailed) {
			a.printError(err)
		}
	}
}

func (a *App) chooseKeysMenu() (keysMenuItem, error) {
	var choice keysMenuItem
	menu := huh.NewSelect[keysMenuItem]().
		Title("Keys").
		Options(
			huh.NewOption("List and manage keys", keysList),
			huh.NewOption("Generate a new key", keysGenerate),
			huh.NewOption("Import keys (file, paste, HTTPS URL)", keysImport),
			huh.NewOption("Back", keysBack),
		).
		Value(&choice)
	err := a.newForm(huh.NewGroup(menu)).Run()
	return choice, err
}

func (a *App) dispatchKeys(ctx context.Context, choice keysMenuItem) error {
	switch choice {
	case keysList:
		return a.browseKeys(ctx)
	case keysGenerate:
		a.printHeading("Generate a new key")
		return a.generateKey(ctx)
	case keysImport:
		a.printHeading("Import keys")
		return a.importKeys(ctx)
	default:
		return nil
	}
}

// loadKeyring returns the cached keyring, listing it from gpg when stale.
func (a *App) loadKeyring(ctx context.Context) (*keyring, error) {
	if a.keyring != nil {
		return a.keyring, nil
	}
	publicKeys, err := a.listKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	secretKeys, err := a.listKeys(ctx, true)
	if err != nil {
		return nil, err
	}
	ring := &keyring{keys: publicKeys, hasSecret: make(map[string]bool, len(secretKeys))}
	for _, key := range secretKeys {
		ring.hasSecret[key.Fingerprint] = true
	}
	if a.Config.OwnertrustFromTrustDB {
		if ring.ownertrust, err = a.readOwnertrust(ctx); err != nil {
			return nil, err
		}
	}
	a.keyring = ring
	return ring, nil
}

// invalidateKeyring drops the cache after any command that may change keys.
func (a *App) invalidateKeyring() { a.keyring = nil }

func (a *App) listKeys(ctx context.Context, secret bool) ([]gpg.Key, error) {
	if secret {
		return a.listSecretKeys(ctx)
	}
	listing, err := a.runReadOnly(ctx, gpg.ListKeysCommand(false))
	if err != nil {
		return nil, err
	}
	return gpg.ParseKeys(listing.Stdout)
}

// listSecretKeys lists the own keys. gpg without post-quantum support fails
// the listing when an own key's public key has a Kyber subkey (fetched after
// adding it on gpg 2.5), though it lists every key: that failure alone is
// accepted with a warning, so the keyring stays usable.
func (a *App) listSecretKeys(ctx context.Context) ([]gpg.Key, error) {
	cmd := gpg.ListKeysCommand(true)
	a.printReadOnly(cmd)
	result, err := a.Runner.Run(ctx, cmd)
	if err != nil {
		return nil, err
	}
	keys, parseErr := gpg.ParseKeys(result.Stdout)
	if result.ExitCode == 0 {
		return keys, parseErr
	}
	unreadable, tolerated := gpg.KyberKeygripFailure(result, keys)
	if parseErr != nil || a.GPG.Capabilities.PostQuantum || !tolerated {
		a.printGPGFailure(result)
		return nil, errGPGFailed
	}
	for _, key := range unreadable {
		if a.pqUnreadableWarned[key.Fingerprint] {
			continue
		}
		if a.pqUnreadableWarned == nil {
			a.pqUnreadableWarned = map[string]bool{}
		}
		a.pqUnreadableWarned[key.Fingerprint] = true
		fmt.Fprintf(a.out, "warning: gpg %s can't read the post-quantum subkey of %s (%s); gpg %s or newer can.\n",
			a.GPG.Version, primaryUserID(key), key.KeyID, gpg.PQMinVersion)
	}
	return keys, nil
}

func (a *App) readOwnertrust(ctx context.Context) (map[string]gpg.Ownertrust, error) {
	exported, err := a.runReadOnly(ctx, gpg.ExportOwnertrustCommand())
	if err != nil {
		return nil, err
	}
	return gpg.ParseOwnertrustExport(exported.Stdout), nil
}

// printReadOnly shows a read-only command as it runs.
func (a *App) printReadOnly(cmd gpg.Command) {
	fmt.Fprintf(a.out, "  ran: %s   %s\n", cmd.Label(), a.Runner.Preview(cmd))
}

// runReadOnly shows and runs a command that cannot change anything, without
// asking for confirmation.
func (a *App) runReadOnly(ctx context.Context, cmd gpg.Command) (gpg.Result, error) {
	a.printReadOnly(cmd)
	result, err := a.Runner.Run(ctx, cmd)
	if err != nil {
		return result, err
	}
	if result.ExitCode != 0 {
		a.printGPGFailure(result)
		return result, errGPGFailed
	}
	return result, nil
}

// browseKeys lists keys and opens the chosen one until the user goes back.
func (a *App) browseKeys(ctx context.Context) error {
	for {
		a.printHeading("Keys")
		ring, err := a.loadKeyring(ctx)
		if err != nil {
			return err
		}
		a.blankLine()
		renderKeyTable(a.out, ring, time.Now())
		if len(ring.keys) == 0 {
			return nil
		}
		fpr, err := a.pickKey(ring, "Choose a key (type / to filter)")
		if errors.Is(err, huh.ErrUserAborted) || fpr == "" {
			return nil
		}
		if err != nil {
			return err
		}
		if err := a.manageKey(ctx, fpr); err != nil {
			return err
		}
	}
}

// pickKey returns the chosen key's fingerprint, or "" for Back.
func (a *App) pickKey(ring *keyring, title string) (string, error) {
	options := make([]huh.Option[string], 0, len(ring.keys)+1)
	for _, key := range ring.keys {
		options = append(options, huh.NewOption(keyPickerLabel(key, ring.hasSecret[key.Fingerprint]), key.Fingerprint))
	}
	options = append(options, huh.NewOption("Back", ""))

	var fpr string
	picker := huh.NewSelect[string]().Title(title).Options(options...).Height(min(len(options)+2, 15)).Value(&fpr)
	err := a.newForm(huh.NewGroup(picker)).Run()
	return fpr, err
}

// manageKey shows one key and runs actions on it until Back or the key is gone.
func (a *App) manageKey(ctx context.Context, fpr string) error {
	for {
		ring, err := a.loadKeyring(ctx)
		if err != nil {
			return err
		}
		key, found := ring.find(fpr)
		if !found {
			return nil
		}
		renderKeyDetail(a.out, ring, key, time.Now())

		hasSecret := ring.hasSecret[fpr]
		action, err := a.chooseKeyAction(key, hasSecret)
		if errors.Is(err, huh.ErrUserAborted) || action == actionBack {
			return nil
		}
		if err != nil {
			return err
		}
		err = a.runKeyAction(ctx, action, key, hasSecret)
		if err != nil && !errors.Is(err, errGPGFailed) {
			a.printError(err)
		}
	}
}

func (a *App) chooseKeyAction(key gpg.Key, hasSecret bool) (keyAction, error) {
	var action keyAction
	menu := huh.NewSelect[keyAction]().Title("Key actions").Options(a.keyActionOptions(key, hasSecret, time.Now())...).Value(&action)
	err := a.newForm(huh.NewGroup(menu)).Run()
	return action, err
}

// keyActionOptions lists the actions for key at now. A Kyber subkey is
// offered only for a usable own key: gpg adds one to an expired key, already
// expired.
func (a *App) keyActionOptions(key gpg.Key, hasSecret bool, now time.Time) []huh.Option[keyAction] {
	options := []huh.Option[keyAction]{huh.NewOption("Show public key (no file)", actionShowPublic), huh.NewOption("Export public key", actionExportPublic)}
	if hasSecret {
		options = append(options,
			huh.NewOption("Export secret key", actionExportSecret),
			huh.NewOption("Change expiry", actionSetExpiry),
		)
		if a.GPG.Capabilities.PostQuantum && key.IsUsableAt(now) {
			options = append(options, huh.NewOption("Add post-quantum subkey", actionAddPQSubkey))
		}
	}
	options = append(options, huh.NewOption("Set owner trust", actionSetOwnertrust))
	if hasSecret {
		options = append(options,
			huh.NewOption("Create revocation certificate", actionGenRevoke),
			huh.NewOption("Delete secret and public key", actionDelete),
		)
	} else {
		options = append(options, huh.NewOption("Delete public key", actionDelete))
	}
	return append(options, huh.NewOption("Back", actionBack))
}

func (a *App) runKeyAction(ctx context.Context, action keyAction, key gpg.Key, hasSecret bool) error {
	switch action {
	case actionShowPublic:
		a.printHeading("Show public key")
		return a.showPublicKey(ctx, key)
	case actionExportPublic:
		a.printHeading("Export public key")
		return a.exportKey(ctx, key, false)
	case actionExportSecret:
		a.printHeading("Export secret key")
		return a.exportKey(ctx, key, true)
	case actionSetExpiry:
		a.printHeading("Change expiry")
		return a.changeExpiry(ctx, key)
	case actionAddPQSubkey:
		a.printHeading("Add post-quantum subkey")
		return a.addPostQuantumSubkey(ctx, key)
	case actionSetOwnertrust:
		a.printHeading("Set owner trust")
		return a.setOwnertrust(ctx, key)
	case actionGenRevoke:
		a.printHeading("Create revocation certificate")
		return a.createRevocationCertificate(ctx, key)
	case actionDelete:
		a.printHeading("Delete key")
		return a.deleteKey(ctx, key, hasSecret)
	default:
		return nil
	}
}

// confirmTypedFingerprint guards destructive or secret-exposing actions: the
// user must type the full fingerprint (spaces allowed).
func (a *App) confirmTypedFingerprint(warning, fpr string) (bool, error) {
	fmt.Fprintf(a.out, "\n%s\nFingerprint: %s\n\n", warning, groupFingerprint(fpr))
	var typed string
	validate := func(v string) error {
		if v == "" || normalizeFingerprint(v) == fpr {
			return nil
		}
		return errors.New("does not match the fingerprint; leave empty to cancel")
	}
	field := huh.NewInput().Title("Type the full fingerprint to confirm (empty cancels)").Value(&typed).Validate(validate)
	if err := a.newForm(huh.NewGroup(field)).Run(); err != nil {
		return false, err
	}
	confirmed := normalizeFingerprint(typed) == fpr
	if !confirmed {
		fmt.Fprintln(a.out, "Cancelled.")
	}
	return confirmed, nil
}

func normalizeFingerprint(typed string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(typed), " ", ""))
}
