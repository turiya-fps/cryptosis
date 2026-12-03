package gpg

import (
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseKeysPublicListing(t *testing.T) {
	keys, err := ParseKeys(readFixture(t, "public-keys.colons"))
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}
	if len(keys) != 3 {
		t.Fatalf("got %d keys, want 3", len(keys))
	}

	modern := keys[0]
	if modern.Secret {
		t.Error("public key marked secret")
	}
	if modern.Fingerprint != "BB11B7DC4D321FCCFB1212E7438F68FF5D06DB72" {
		t.Errorf("fingerprint = %q", modern.Fingerprint)
	}
	if modern.AlgoName() != "ed25519" || modern.Capabilities != "scESC" || modern.OwnerTrust != "u" {
		t.Errorf("algo/caps/trust = %q/%q/%q", modern.AlgoName(), modern.Capabilities, modern.OwnerTrust)
	}
	if want := time.Unix(1857321022, 0).UTC(); !modern.Expires.Equal(want) {
		t.Errorf("expires = %v, want %v", modern.Expires, want)
	}
	if len(modern.UIDs) != 1 || modern.UIDs[0].UserID != "Test: User <t@example.org>" {
		t.Errorf("uids = %+v", modern.UIDs)
	}
	if len(modern.Subkeys) != 1 || modern.Subkeys[0].Fingerprint != "D737A7024C7BE62566570F7FAE15556F3D6C30EE" {
		t.Errorf("subkeys = %+v", modern.Subkeys)
	}
	if !modern.Subkeys[0].Expires.IsZero() {
		t.Errorf("subkey without expiry parsed as %v", modern.Subkeys[0].Expires)
	}
}

func TestParseKeysUnescapesUserIDsWithoutSanitizing(t *testing.T) {
	keys, err := ParseKeys(readFixture(t, "public-keys.colons"))
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}

	legacy := keys[1]

	if legacy.UIDs[0].UserID != "Evil\x1b[2J\\name <e@example.org>" {
		t.Errorf("uid = %q", legacy.UIDs[0].UserID)
	}
	if len(legacy.UIDs) != 2 {
		t.Errorf("got %d uids, want 2", len(legacy.UIDs))
	}
}

func TestParseKeysAcceptsV5FingerprintsAndUnknownAlgos(t *testing.T) {
	keys, err := ParseKeys(readFixture(t, "public-keys.colons"))
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}

	if len(keys[1].Fingerprint) != 64 || keys[1].AlgoName() != "RSA 4096" {
		t.Errorf("v5 key: fpr %q algo %q", keys[1].Fingerprint, keys[1].AlgoName())
	}
	if keys[2].AlgoName() != "algo 99" {
		t.Errorf("unknown algo name = %q", keys[2].AlgoName())
	}
	if want := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC); !keys[2].Created.Equal(want) {
		t.Errorf("ISO created = %v, want %v", keys[2].Created, want)
	}
}

func TestParseKeysSecretListing(t *testing.T) {
	keys, err := ParseKeys(readFixture(t, "secret-keys.colons"))
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}

	if len(keys) != 1 || !keys[0].Secret {
		t.Fatalf("keys = %+v", keys)
	}
	if keys[0].Subkeys[0].Fingerprint != "D737A7024C7BE62566570F7FAE15556F3D6C30EE" {
		t.Errorf("keygrip grp record leaked into fingerprint: %q", keys[0].Subkeys[0].Fingerprint)
	}
}

func TestParseKeysRejectsMalformedListings(t *testing.T) {
	tests := map[string]string{
		"subkey first":       "sub:u:255:18:AE15556F3D6C30EE:1794249022::::::e:::::cv25519::\n",
		"uid first":          "uid:u::::1::X::name::\n",
		"invalid fpr":        "pub:u:255:22:438F68FF5D06DB72:1::::::sc:\nfpr:::::::::bb11b7dc:\n",
		"missing fpr":        "pub:u:255:22:438F68FF5D06DB72:1::::::sc:\n",
		"lower-case fpr":     "pub:u:255:22:438F68FF5D06DB72:1::::::sc:\nfpr:::::::::bb11b7dc4d321fccfb1212e7438f68ff5d06db72:\n",
		"missing subkey fpr": "pub:u:255:22:438F68FF5D06DB72:1::::::sc:\nfpr:::::::::BB11B7DC4D321FCCFB1212E7438F68FF5D06DB72:\nsub:u:255:18:AE15556F3D6C30EE:1::::::e:\n",
	}
	for name, listing := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKeys([]byte(listing))
			if !errors.Is(err, ErrMalformedListing) {
				t.Errorf("err = %v, want ErrMalformedListing", err)
			}
		})
	}
}

func TestUnescapeColonField(t *testing.T) {
	tests := map[string]string{
		`plain`:      "plain",
		`a\x3ab`:     "a:b",
		`a\x5cx41`:   `a\x41`,
		`bad\xZZ`:    `bad\xZZ`,
		`trailing\x`: `trailing\x`,
		`short\x4`:   `short\x4`,
	}
	for in, want := range tests {
		if got := unescapeColonField(in); got != want {
			t.Errorf("unescapeColonField(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsKeyID(t *testing.T) {
	tests := map[string]bool{
		"438F68FF5D06DB72":   true,
		"438f68ff5d06db72":   false,
		"5D06DB72":           false,
		"438F68FF5D06DB7G":   false,
		"\x1b[1A5D06DB72AAA": false,
		"":                   false,
	}
	for in, want := range tests {
		if got := IsKeyID(in); got != want {
			t.Errorf("IsKeyID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsFingerprint(t *testing.T) {
	tests := map[string]bool{
		"BB11B7DC4D321FCCFB1212E7438F68FF5D06DB72":                         true,
		"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF": true,
		"bb11b7dc4d321fccfb1212e7438f68ff5d06db72":                         false,
		"438F68FF5D06DB72":                         false,
		"BB11B7DC4D321FCCFB1212E7438F68FF5D06DB7G": false,
		"--delete-secret-keys":                     false,
		"":                                         false,
	}
	for in, want := range tests {
		if got := IsFingerprint(in); got != want {
			t.Errorf("IsFingerprint(%q) = %v, want %v", in, got, want)
		}
	}
}

func FuzzParseKeys(f *testing.F) {
	f.Add(readFixtureForFuzz(f, "public-keys.colons"))
	f.Add(readFixtureForFuzz(f, "secret-keys.colons"))
	for _, name := range []string{"pub-2.5.colons", "sec-2.5.colons", "pub-2.4.colons", "sec-2.4.colons"} {
		f.Add(readFixtureForFuzz(f, "pq/"+name))
	}
	f.Add([]byte("pub:::\nfpr\nuid\nsub\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := ParseKeys(data)
		if err != nil {
			return
		}
		for _, key := range keys {
			if !IsFingerprint(key.Fingerprint) {
				t.Fatalf("accepted key with invalid fingerprint %q", key.Fingerprint)
			}
			_ = key.AlgoName()
			if sub, ok := key.PostQuantumSubkey(time.Now()); ok && (!sub.IsPostQuantum() || !IsFingerprint(sub.Fingerprint)) {
				t.Fatalf("PostQuantumSubkey returned %+v", sub)
			}
		}
	})
}

func readFixtureForFuzz(f *testing.F, name string) []byte {
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		f.Fatal(err)
	}
	return data
}

func TestParseKeysKyberSubkeys(t *testing.T) {
	const (
		pqPrimary = "320C51D7F25394B322A4CD562D2AA118CF957715"
		cvSubkey  = "F5DAB1B82D9A5F918BEEA5DCCF998F373790DC26"
		kySubkey  = "599F591DA6DDAE4EEA99044A57F03D9E4BFBD3B4CE5148D7786BC8FDF5D94314"
	)
	type subkeyView struct {
		Fingerprint, KeyID, Validity, AlgoName string
		PostQuantum                            bool
	}
	tests := map[string]struct {
		fixture string
		want    []subkeyView
	}{
		"gpg 2.5 public listing": {
			fixture: "pq/pub-2.5.colons",
			want: []subkeyView{
				{cvSubkey, "CF998F373790DC26", "u", "cv25519", false},
				{kySubkey, "599F591DA6DDAE4E", "u", "ky768_cv25519", true},
			},
		},
		"gpg 2.5 secret listing": {
			fixture: "pq/sec-2.5.colons",
			want: []subkeyView{
				{cvSubkey, "CF998F373790DC26", "u", "cv25519", false},
				{kySubkey, "599F591DA6DDAE4E", "u", "ky768_cv25519", true},
			},
		},
		"gpg 2.4 lists Kyber without a curve and as invalid": {
			fixture: "pq/pub-2.4.colons",
			want: []subkeyView{
				{cvSubkey, "CF998F373790DC26", "-", "cv25519", false},
				{kySubkey, "599F591DA6DDAE4E", "i", "Kyber", true},
			},
		},
		"gpg 2.4 secret listing with a stub Kyber subkey": {
			fixture: "pq/sec-2.4.colons",
			want: []subkeyView{
				{cvSubkey, "CF998F373790DC26", "-", "cv25519", false},
				{kySubkey, "599F591DA6DDAE4E", "i", "Kyber", true},
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			keys, err := ParseKeys(readFixture(t, tc.fixture))
			if err != nil {
				t.Fatalf("ParseKeys: %v", err)
			}
			if keys[0].Fingerprint != pqPrimary {
				t.Fatalf("first key = %s, want %s", keys[0].Fingerprint, pqPrimary)
			}
			if keys[0].IsPostQuantum() {
				t.Error("ed25519 primary reported as post-quantum")
			}
			var got []subkeyView
			for _, sub := range keys[0].Subkeys {
				got = append(got, subkeyView{sub.Fingerprint, sub.KeyID, sub.Validity, sub.AlgoName(), sub.IsPostQuantum()})
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("subkeys = %+v\nwant %+v", got, tc.want)
			}
		})
	}
}
