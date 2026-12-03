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
	if !strings.ContainsRune(m.Capabilities, 'e') {
		return false
	}
	expired := !m.Expires.IsZero() && now.After(m.Expires)
	unusable := m.Validity == "r" || m.Validity == "e" || m.Validity == "d" || m.Validity == "i"
	return !expired && !unusable
}
