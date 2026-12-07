package ui

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/turiya-fps/cryptosis/internal/gpg"
)

func TestPostQuantumSubkeyStatus(t *testing.T) {
	now := pqTestCreated.Add(24 * time.Hour)
	withExpiry := func(sub gpg.KeyMaterial, expires time.Time) gpg.KeyMaterial {
		sub.Expires = expires
		return sub
	}
	valid := kyberSubkey('K', "u", pqTestCreated)
	older := pqTestCreated.Add(-time.Hour)

	tests := map[string]struct {
		key       gpg.Key
		pqCapable bool
		want      pqSubkeyState
	}{
		"no Kyber subkey":                   {key: pqTestKey(cv25519Subkey('B', pqTestCreated)), pqCapable: true, want: pqSubkeyNone},
		"valid, no expiry":                  {key: pqTestKey(valid), pqCapable: true, want: pqSubkeyValid},
		"valid, expires in 31 days":         {key: pqTestKey(withExpiry(valid, now.Add(31*24*time.Hour))), pqCapable: true, want: pqSubkeyValid},
		"expires within 30 days":            {key: pqTestKey(withExpiry(valid, now.Add(30*24*time.Hour))), pqCapable: true, want: pqSubkeyExpiring},
		"expired by date":                   {key: pqTestKey(withExpiry(valid, now.Add(-time.Minute))), pqCapable: true, want: pqSubkeyExpired},
		"expired by validity":               {key: pqTestKey(kyberSubkey('K', "e", pqTestCreated)), pqCapable: true, want: pqSubkeyExpired},
		"revoked":                           {key: pqTestKey(kyberSubkey('K', "r", pqTestCreated)), pqCapable: true, want: pqSubkeyRevoked},
		"invalid on a PQ gpg":               {key: pqTestKey(kyberSubkey('K', "i", pqTestCreated)), pqCapable: true, want: pqSubkeyUnusable},
		"usable one wins over newer lapsed": {key: pqTestKey(kyberSubkey('K', "u", older), kyberSubkey('L', "r", pqTestCreated)), pqCapable: true, want: pqSubkeyValid},
		"none usable: newest decides":       {key: pqTestKey(kyberSubkey('L', "r", older), withExpiry(kyberSubkey('K', "u", pqTestCreated), now.Add(-time.Minute))), pqCapable: true, want: pqSubkeyExpired},
		"gpg can't check it":                {key: pqTestKey(kyberSubkey('K', "i", pqTestCreated)), pqCapable: false, want: pqSubkeyUnchecked},
		"gpg can't check, expired by date":  {key: pqTestKey(withExpiry(kyberSubkey('K', "i", pqTestCreated), now.Add(-time.Minute))), pqCapable: false, want: pqSubkeyNone},
		"gpg can't check, no Kyber":         {key: pqTestKey(cv25519Subkey('B', pqTestCreated)), pqCapable: false, want: pqSubkeyNone},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := postQuantumSubkeyStatus(tc.key, now, tc.pqCapable)

			if got.state != tc.want {
				t.Errorf("postQuantumSubkeyStatus = %v, want %v", got.state, tc.want)
			}
		})
	}
}

func TestPostQuantumSubkeyStatusLabel(t *testing.T) {
	expires := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		status pqSubkeyStatus
		want   string
	}{
		"none":              {pqSubkeyStatus{state: pqSubkeyNone}, "no PQ subkey"},
		"valid, no expiry":  {pqSubkeyStatus{state: pqSubkeyValid}, "PQ subkey valid, no expiry"},
		"valid with expiry": {pqSubkeyStatus{state: pqSubkeyValid, expires: expires}, "PQ subkey valid until 2026-12-20"},
		"expiring":          {pqSubkeyStatus{state: pqSubkeyExpiring, expires: expires}, "PQ subkey expires 2026-12-20 (within 30 days)"},
		"expired":           {pqSubkeyStatus{state: pqSubkeyExpired}, "PQ subkey expired"},
		"revoked":           {pqSubkeyStatus{state: pqSubkeyRevoked}, "PQ subkey revoked"},
		"unusable":          {pqSubkeyStatus{state: pqSubkeyUnusable}, "PQ subkey unusable"},
		"unchecked":         {pqSubkeyStatus{state: pqSubkeyUnchecked}, "PQ subkey: upgrade gpg to check"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := tc.status.label(); got != tc.want {
				t.Errorf("label = %q, want %q", got, tc.want)
			}
		})
	}
}

// fixtureKeyring is the keyring of a PQ fixture listing, with the keys whose
// fingerprints are in secret marked as own keys.
func fixtureKeyring(t *testing.T, fixture string, secret ...string) *keyring {
	t.Helper()
	data, err := os.ReadFile("../gpg/testdata/pq/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := gpg.ParseKeys(data)
	if err != nil {
		t.Fatal(err)
	}
	ring := &keyring{keys: keys, hasSecret: map[string]bool{}}
	for _, fpr := range secret {
		ring.hasSecret[fpr] = true
	}
	return ring
}

func TestRenderPostQuantumStatus(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	pqGPG := gpg.Info{Bin: "/usr/bin/gpg", Version: gpg.Version{Major: 2, Minor: 5, Patch: 22}, Capabilities: gpg.Capabilities{PostQuantum: true}}
	noKyberGPG := gpg.Info{Bin: "/usr/bin/gpg", Version: gpg.Version{Major: 2, Minor: 5, Patch: 22}}
	oldGPG := gpg.Info{Bin: "/usr/bin/gpg", Version: gpg.Version{Major: 2, Minor: 4, Patch: 4}}
	ring25 := fixtureKeyring(t, "pub-2.5.colons")
	ring25.hasSecret[ring25.keys[0].Fingerprint] = true // PQ Test; Classic Test stays public
	ring24 := fixtureKeyring(t, "pub-2.4.colons")
	for _, key := range ring24.keys {
		ring24.hasSecret[key.Fingerprint] = true
	}

	tests := map[string]struct {
		info    gpg.Info
		ring    *keyring
		want    []string
		notWant []string
	}{
		"PQ gpg lists own keys only": {
			info:    pqGPG,
			ring:    ring25,
			want:    []string{"gpg: /usr/bin/gpg (2.5.22)", "Post-quantum: yes", "PQ Test <pq@example.org>", "PQ subkey valid, no expiry"},
			notWant: []string{"Classic Test", "as of 2026-12"},
		},
		"gpg too old": {
			info: oldGPG,
			ring: ring24,
			want: []string{"Post-quantum: no (gpg 2.4.4 is older than 2.5.14)", "PQ subkey: upgrade gpg to check", "as of 2026-12", "AES-256"},
		},
		"gpg built without Kyber": {
			info: noKyberGPG,
			ring: ring24,
			want: []string{"Post-quantum: no (this gpg build has no Kyber)", "as of 2026-12"},
		},
		"no own keys": {
			info: pqGPG,
			ring: fixtureKeyring(t, "pub-2.5.colons"),
			want: []string{"No secret keys."},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			renderPostQuantumStatus(&out, tc.info, tc.ring, now)

			got := out.String()
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("output lacks %q:\n%s", want, got)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(got, notWant) {
					t.Errorf("output has %q:\n%s", notWant, got)
				}
			}
		})
	}
}

func TestRenderPostQuantumStatusSanitizes(t *testing.T) {
	ring := fixtureKeyring(t, "pub-2.5.colons")
	ring.keys[0].UIDs[0].UserID = "Evil \x1b[2J<evil@example.org>"
	ring.hasSecret[ring.keys[0].Fingerprint] = true
	info := gpg.Info{Bin: "/opt/\x1b]0;x\x07gpg", Capabilities: gpg.Capabilities{PostQuantum: true}}

	var out bytes.Buffer
	renderPostQuantumStatus(&out, info, ring, time.Now())

	if strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Errorf("control characters in output: %q", out.String())
	}
}

// Add post-quantum subkey is offered when the key has no valid Kyber subkey
// or its subkey is about to expire, on a usable own key; Re-publish when the
// key has a Kyber subkey whose state gpg can check.
func TestPostQuantumKeyActions(t *testing.T) {
	now := pqTestCreated.Add(time.Hour)
	expiredPrimary := pqTestKey()
	expiredPrimary.Expires = now.Add(-time.Minute)

	tests := map[string]struct {
		key       gpg.Key
		status    pqSubkeyState
		pqCapable bool
		want      []pqKeyAction
	}{
		"no Kyber subkey":          {key: pqTestKey(), status: pqSubkeyNone, pqCapable: true, want: []pqKeyAction{pqActionAddSubkey, pqActionBack}},
		"valid Kyber subkey":       {key: pqTestKey(), status: pqSubkeyValid, pqCapable: true, want: []pqKeyAction{pqActionRepublish, pqActionBack}},
		"expiring Kyber subkey":    {key: pqTestKey(), status: pqSubkeyExpiring, pqCapable: true, want: []pqKeyAction{pqActionAddSubkey, pqActionRepublish, pqActionBack}},
		"expired Kyber subkey":     {key: pqTestKey(), status: pqSubkeyExpired, pqCapable: true, want: []pqKeyAction{pqActionAddSubkey, pqActionRepublish, pqActionBack}},
		"revoked Kyber subkey":     {key: pqTestKey(), status: pqSubkeyRevoked, pqCapable: true, want: []pqKeyAction{pqActionAddSubkey, pqActionRepublish, pqActionBack}},
		"unusable Kyber subkey":    {key: pqTestKey(), status: pqSubkeyUnusable, pqCapable: true, want: []pqKeyAction{pqActionAddSubkey, pqActionRepublish, pqActionBack}},
		"primary expired":          {key: expiredPrimary, status: pqSubkeyNone, pqCapable: true, want: []pqKeyAction{pqActionBack}},
		"gpg not PQ-capable":       {key: pqTestKey(), status: pqSubkeyNone, pqCapable: false, want: []pqKeyAction{pqActionBack}},
		"gpg can't check a subkey": {key: pqTestKey(), status: pqSubkeyUnchecked, pqCapable: false, want: []pqKeyAction{pqActionBack}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var got []pqKeyAction
			for _, option := range postQuantumKeyActions(tc.key, tc.status, tc.pqCapable, now) {
				got = append(got, option.Value)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("actions = %v, want %v", got, tc.want)
			}
		})
	}
}

// keys.openpgp.org strips Kyber subkeys on upload (ANALYSIS U1), so a key
// with one gets that note before publishing there. Other keyservers are
// untested and keep the gpg 2.2 note.
func TestPostQuantumPublishNote(t *testing.T) {
	kyber := pqTestKey(cv25519Subkey('B', pqTestCreated), kyberSubkey('K', "u", pqTestCreated))
	classical := pqTestKey(cv25519Subkey('B', pqTestCreated))

	tests := map[string]struct {
		key       gpg.Key
		keyserver string
		want      string
	}{
		"keys.openpgp.org":           {key: kyber, keyserver: "https://keys.openpgp.org", want: keysOpenPGPStripsNote},
		"keys.openpgp.org, any case": {key: kyber, keyserver: "https://KEYS.openpgp.org:443/", want: keysOpenPGPStripsNote},
		"other keyserver":            {key: kyber, keyserver: "https://keyserver.ubuntu.com", want: keyserverGPG22Note},
		"lookalike host":             {key: kyber, keyserver: "https://keys.openpgp.org.example.net", want: keyserverGPG22Note},
		"revoked Kyber subkey":       {key: pqTestKey(kyberSubkey('K', "r", pqTestCreated)), keyserver: "https://keys.openpgp.org", want: keysOpenPGPStripsNote},
		"classical key":              {key: classical, keyserver: "https://keys.openpgp.org", want: ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := postQuantumPublishNote(tc.key, tc.keyserver); got != tc.want {
				t.Errorf("postQuantumPublishNote = %q, want %q", got, tc.want)
			}
		})
	}
}
