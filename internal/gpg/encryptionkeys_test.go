package gpg

import (
	"strings"
	"testing"
	"time"
)

func TestPostQuantumSubkey(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	subkey := func(fill string, algo int, validity string, created time.Time) KeyMaterial {
		return KeyMaterial{
			Fingerprint:  strings.Repeat(fill, 64),
			Algo:         algo,
			Validity:     validity,
			Created:      created,
			Capabilities: "e",
		}
	}
	cv := func(created time.Time) KeyMaterial {
		m := subkey("C", 18, "u", created)
		m.Fingerprint = strings.Repeat("C", 40)
		return m
	}
	ky := func(fill, validity string, created time.Time) KeyMaterial {
		return subkey(fill, KyberAlgo, validity, created)
	}
	withExpiry := func(m KeyMaterial, expires time.Time) KeyMaterial {
		m.Expires = expires
		return m
	}
	withCapabilities := func(m KeyMaterial, capabilities string) KeyMaterial {
		m.Capabilities = capabilities
		return m
	}
	older, newer := now.Add(-20*day), now.Add(-10*day)

	tests := map[string]struct {
		subkeys []KeyMaterial
		wantFpr string // empty when no subkey qualifies
	}{
		"no subkeys":                        {},
		"classical subkey only":             {subkeys: []KeyMaterial{cv(older)}},
		"valid Kyber subkey":                {subkeys: []KeyMaterial{cv(older), ky("A", "u", newer)}, wantFpr: strings.Repeat("A", 64)},
		"Kyber older than cv25519":          {subkeys: []KeyMaterial{ky("A", "u", older), cv(newer)}, wantFpr: strings.Repeat("A", 64)},
		"validity not yet computed":         {subkeys: []KeyMaterial{ky("A", "-", newer)}, wantFpr: strings.Repeat("A", 64)},
		"Kyber marked expired":              {subkeys: []KeyMaterial{cv(older), ky("A", "e", newer)}},
		"Kyber past its expiry date":        {subkeys: []KeyMaterial{cv(older), withExpiry(ky("A", "u", newer), now.Add(-day))}},
		"Kyber expiring later":              {subkeys: []KeyMaterial{withExpiry(ky("A", "u", newer), now.Add(day))}, wantFpr: strings.Repeat("A", 64)},
		"Kyber revoked":                     {subkeys: []KeyMaterial{cv(older), ky("A", "r", newer)}},
		"Kyber disabled":                    {subkeys: []KeyMaterial{ky("A", "d", newer)}},
		"Kyber invalid (as gpg 2.4 shows)":  {subkeys: []KeyMaterial{ky("A", "i", newer)}},
		"Kyber without encrypt capability":  {subkeys: []KeyMaterial{withCapabilities(ky("A", "u", newer), "s")}},
		"two Kyber subkeys, newest wins":    {subkeys: []KeyMaterial{ky("A", "u", older), ky("B", "u", newer)}, wantFpr: strings.Repeat("B", 64)},
		"newest wins regardless of order":   {subkeys: []KeyMaterial{ky("B", "u", newer), ky("A", "u", older)}, wantFpr: strings.Repeat("B", 64)},
		"newest revoked, older still valid": {subkeys: []KeyMaterial{ky("A", "u", older), ky("B", "r", newer)}, wantFpr: strings.Repeat("A", 64)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			key := Key{
				KeyMaterial: KeyMaterial{Fingerprint: strings.Repeat("F", 40), Algo: 22, Validity: "u", Capabilities: "scESC"},
				Subkeys:     tc.subkeys,
			}

			got, ok := key.PostQuantumSubkey(now)

			if gotFpr := map[bool]string{true: got.Fingerprint}[ok]; gotFpr != tc.wantFpr {
				t.Errorf("PostQuantumSubkey = %q, %v; want %q", got.Fingerprint, ok, tc.wantFpr)
			}
		})
	}
}

func TestPostQuantumSubkeyFromListings(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		fixture string
		wantOK  bool
	}{
		"gpg 2.5": {fixture: "pq/pub-2.5.colons", wantOK: true},
		"gpg 2.4": {fixture: "pq/pub-2.4.colons", wantOK: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			keys, err := ParseKeys(readFixture(t, tc.fixture))
			if err != nil {
				t.Fatal(err)
			}

			got, ok := keys[0].PostQuantumSubkey(now)

			if ok != tc.wantOK {
				t.Fatalf("PostQuantumSubkey ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got.Fingerprint != "599F591DA6DDAE4EEA99044A57F03D9E4BFBD3B4CE5148D7786BC8FDF5D94314" {
				t.Errorf("fingerprint = %s", got.Fingerprint)
			}
		})
	}
}

func TestIsUsableAt(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		validity string
		expires  time.Time
		want     bool
	}{
		"ultimate, no expiry":       {validity: "u", want: true},
		"validity not yet computed": {validity: "-", want: true},
		"expiring later":            {validity: "u", expires: now.Add(time.Hour), want: true},
		"past its expiry date":      {validity: "u", expires: now.Add(-time.Hour)},
		"marked expired":            {validity: "e"},
		"revoked":                   {validity: "r"},
		"disabled":                  {validity: "d"},
		"invalid":                   {validity: "i"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			m := KeyMaterial{Validity: tc.validity, Expires: tc.expires}
			if got := m.IsUsableAt(now); got != tc.want {
				t.Errorf("IsUsableAt = %v, want %v", got, tc.want)
			}
		})
	}
}
