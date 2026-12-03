package gpg

import (
	"strings"
	"time"
)

// HasUsableEncryptionKey reports whether the key itself or a subkey can
// encrypt at now. Capability letters are lowercase for a key's own uses; the
// uppercase E on a primary is only gpg's whole-key summary and does not count.
func (k Key) HasUsableEncryptionKey(now time.Time) bool {
	if k.canEncryptAt(now) {
		return true
	}
	for _, sub := range k.Subkeys {
		if sub.canEncryptAt(now) {
			return true
		}
	}
	return false
}

// canEncryptAt reports whether this key material has the encrypt capability
// and is neither revoked, expired, disabled nor invalid at now.
func (m KeyMaterial) canEncryptAt(now time.Time) bool {
	return strings.ContainsRune(m.Capabilities, 'e') && m.IsUsableAt(now)
}

// IsUsableAt reports whether this key material is neither revoked, expired,
// disabled nor invalid at now.
func (m KeyMaterial) IsUsableAt(now time.Time) bool {
	expired := !m.Expires.IsZero() && now.After(m.Expires)
	unusable := m.Validity == "r" || m.Validity == "e" || m.Validity == "d" || m.Validity == "i"
	return !expired && !unusable
}

// PostQuantumSubkey returns the newest Kyber subkey that can encrypt at now,
// by the same rules as HasUsableEncryptionKey. gpg itself prefers the newest
// encryption subkey of any algorithm, so cryptosis pins this one to make sure
// a usable Kyber subkey is used. gpg 2.4 lists Kyber subkeys as invalid, so
// none qualifies there.
func (k Key) PostQuantumSubkey(now time.Time) (KeyMaterial, bool) {
	var newest KeyMaterial
	found := false
	for _, sub := range k.Subkeys {
		if !sub.IsPostQuantum() || !sub.canEncryptAt(now) {
			continue
		}
		if !found || sub.Created.After(newest.Created) {
			newest, found = sub, true
		}
	}
	return newest, found
}
