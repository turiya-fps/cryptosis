package ui

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/turiya-fps/cryptosis/internal/config"
	"github.com/turiya-fps/cryptosis/internal/gpg"
)

func kyberSubkey(fill rune, validity string, created time.Time) gpg.KeyMaterial {
	return gpg.KeyMaterial{
		Fingerprint:  strings.Repeat(string(fill), 64),
		KeyID:        strings.Repeat(string(fill), 16),
		Algo:         gpg.KyberAlgo,
		Validity:     validity,
		Created:      created,
		Capabilities: "e",
	}
}

func withSubkeys(key gpg.Key, subkeys ...gpg.KeyMaterial) gpg.Key {
	key.Subkeys = append(key.Subkeys, subkeys...)
	return key
}

func TestClassifyPostQuantum(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	created := now.Add(-48 * time.Hour)
	classical := withEncryptionSubkey(validKey(repeatRune('A'), "f"))
	expiredKyber := kyberSubkey('K', "u", created)
	expiredKyber.Expires = now.Add(-time.Hour)

	tests := map[string]struct {
		key        gpg.Key
		pqCapable  bool
		want       pqState
		wantSubkey string
	}{
		"classical key, PQ gpg":         {key: classical, pqCapable: true, want: pqNone},
		"classical key, classical gpg":  {key: classical, pqCapable: false, want: pqNone},
		"valid Kyber, PQ gpg":           {key: withSubkeys(classical, kyberSubkey('K', "u", created)), pqCapable: true, want: pqReady, wantSubkey: strings.Repeat("K", 64)},
		"valid Kyber, classical gpg":    {key: withSubkeys(classical, kyberSubkey('K', "u", created)), pqCapable: false, want: pqNeedsUpgrade},
		"Kyber as gpg 2.4 lists it":     {key: withSubkeys(classical, kyberSubkey('K', "i", created)), pqCapable: false, want: pqNeedsUpgrade},
		"invalid Kyber on PQ gpg":       {key: withSubkeys(classical, kyberSubkey('K', "i", created)), pqCapable: true, want: pqLapsed},
		"revoked Kyber, PQ gpg":         {key: withSubkeys(classical, kyberSubkey('K', "r", created)), pqCapable: true, want: pqLapsed},
		"expired Kyber, PQ gpg":         {key: withSubkeys(classical, expiredKyber), pqCapable: true, want: pqLapsed},
		"expired Kyber, classical gpg":  {key: withSubkeys(classical, expiredKyber), pqCapable: false, want: pqNone},
		"revoked Kyber, gpg 2.5.13":     {key: withSubkeys(classical, kyberSubkey('K', "r", created)), pqCapable: false, want: pqNone},
		"one lapsed, one valid, PQ gpg": {key: withSubkeys(classical, kyberSubkey('L', "r", created), kyberSubkey('K', "u", created)), pqCapable: true, want: pqReady, wantSubkey: strings.Repeat("K", 64)},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, subkey := classifyPostQuantum(tc.key, now, tc.pqCapable)

			if got != tc.want || subkey != tc.wantSubkey {
				t.Errorf("classifyPostQuantum = %v, %q; want %v, %q", got, subkey, tc.want, tc.wantSubkey)
			}
		})
	}
}

// gpg 2.4 lists every Kyber subkey as invalid. It keeps the expiry date but
// not the revocation, so a revoked subkey looks like a valid one there.
func TestClassifyPostQuantumFromGPG24Listing(t *testing.T) {
	tests := map[string]struct {
		fixture string
		key     int
		want    pqState
	}{
		"valid Kyber subkey":   {fixture: "pub-2.4.colons", key: 0, want: pqNeedsUpgrade},
		"revoked Kyber subkey": {fixture: "pub-lapsed-2.4.colons", key: 0, want: pqNeedsUpgrade},
		"expired Kyber subkey": {fixture: "pub-lapsed-2.4.colons", key: 1, want: pqNone},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("../gpg/testdata/pq/" + tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			keys, err := gpg.ParseKeys(data)
			if err != nil {
				t.Fatal(err)
			}

			got, _ := classifyPostQuantum(keys[tc.key], time.Now(), false)

			if got != tc.want {
				t.Errorf("classifyPostQuantum = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRecipientLabelPostQuantumBadge(t *testing.T) {
	key := withEncryptionSubkey(validKey(repeatRune('A'), "f"))
	tests := map[string]struct {
		pq   pqState
		want string
	}{
		"ready":         {pq: pqReady, want: "  [PQ]"},
		"needs upgrade": {pq: pqNeedsUpgrade, want: "  [PQ subkey: upgrade gpg to check]"},
		"lapsed":        {pq: pqLapsed, want: ""},
		"none":          {pq: pqNone, want: ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := recipientLabel(recipient{key: key, status: recipientOK, pq: tc.pq})

			if want := "Owner <owner@example.org>  AAAAAAAAAAAAAAAA" + tc.want; got != want {
				t.Errorf("label = %q, want %q", got, want)
			}
		})
	}
}

func TestEncryptTargetsPinsReadyKyberSubkeys(t *testing.T) {
	classical := withEncryptionSubkey(validKey(repeatRune('A'), "f"))
	upgrade := withEncryptionSubkey(validKey(repeatRune('B'), "f"))
	ready := withEncryptionSubkey(validKey(repeatRune('C'), "f"))
	chosen := []recipient{
		{key: classical, pq: pqNone},
		{key: upgrade, pq: pqNeedsUpgrade},
		{key: ready, pq: pqReady, pqSubkey: strings.Repeat("K", 64)},
		{key: ready, pq: pqLapsed},
	}

	got := encryptTargets(chosen)

	want := []gpg.EncryptTo{
		{Fpr: repeatRune('A')},
		{Fpr: repeatRune('B')},
		{Fpr: strings.Repeat("K", 64), Pinned: true},
		{Fpr: repeatRune('C')},
	}
	if !slices.Equal(got, want) {
		t.Errorf("encryptTargets = %+v\nwant %+v", got, want)
	}
}

func TestCheckPostQuantumPolicy(t *testing.T) {
	ready := recipient{key: withEncryptionSubkey(validKey(repeatRune('A'), "f")), pq: pqReady, pqSubkey: strings.Repeat("K", 64)}
	classical := recipient{key: withEncryptionSubkey(validKey(repeatRune('B'), "f")), pq: pqNone}
	lapsed := recipient{key: withEncryptionSubkey(validKey(repeatRune('C'), "f")), pq: pqLapsed}
	classical.key.UIDs[0].UserID = "Bob \x1b[31m<bob@example.org>"
	pqGPG := gpg.Info{Version: gpg.Version{Major: 2, Minor: 5, Patch: 22}, Capabilities: gpg.Capabilities{PostQuantum: true}}
	classicalGPG := gpg.Info{Version: gpg.Version{Major: 2, Minor: 4, Patch: 8}}

	tests := map[string]struct {
		require  bool
		gpg      gpg.Info
		chosen   []recipient
		wantOK   bool
		wantText []string // printed lines that must appear
	}{
		"setting off allows classical recipients": {
			gpg: classicalGPG, chosen: []recipient{classical}, wantOK: true,
		},
		"every recipient ready": {
			require: true, gpg: pqGPG, chosen: []recipient{ready, ready}, wantOK: true,
		},
		"gpg cannot do PQ": {
			require: true, gpg: classicalGPG, chosen: []recipient{ready},
			wantText: []string{"Require post-quantum recipients", "gpg 2.4.8", "2.5.14", "gpg & post-quantum"},
		},
		"a recipient without a usable Kyber subkey": {
			require: true, gpg: pqGPG, chosen: []recipient{ready, classical, lapsed},
			wantText: []string{
				"Require post-quantum recipients",
				"BBBBBBBBBBBBBBBB  Bob [31m<bob@example.org>  (no post-quantum subkey)",
				"CCCCCCCCCCCCCCCC  Owner <owner@example.org>  (post-quantum subkey expired or revoked)",
				"gpg & post-quantum",
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			startup := Startup{GPG: tc.gpg, Config: config.Default()}
			startup.Config.RequirePostQuantumRecipients = tc.require
			app := New(startup, &out)

			ok := app.checkPostQuantumPolicy(tc.chosen)

			if ok != tc.wantOK {
				t.Errorf("checkPostQuantumPolicy = %v, want %v; printed:\n%s", ok, tc.wantOK, out.String())
			}
			if tc.wantOK && out.Len() > 0 {
				t.Errorf("printed %q when allowed", out.String())
			}
			for _, want := range tc.wantText {
				if !strings.Contains(out.String(), want) {
					t.Errorf("printed:\n%s\nwant it to contain %q", out.String(), want)
				}
			}
			if strings.Contains(out.String(), "AAAAAAAAAAAAAAAA") {
				t.Errorf("ready recipient listed in refusal:\n%s", out.String())
			}
		})
	}
}

func TestPostQuantumSummary(t *testing.T) {
	named := func(fill rune, uid string, pq pqState) recipient {
		key := withEncryptionSubkey(validKey(repeatRune(fill), "f"))
		key.UIDs[0].UserID = uid
		return recipient{key: key, pq: pq}
	}
	alice := named('A', "Alice <alice@example.org>", pqReady)
	bob := named('B', "Bob \x1b[2J<bob@example.org>", pqNone)
	carol := named('C', "Carol <carol@example.org>", pqLapsed)
	dave := named('D', "Dave <dave@example.org>", pqNeedsUpgrade)
	long := named('E', strings.Repeat("x", 80), pqReady)

	tests := map[string]struct {
		chosen    []recipient
		pqCapable bool
		want      string
	}{
		"classical gpg, no Kyber recipients: nothing changes": {
			chosen: []recipient{bob}, want: "",
		},
		"PQ gpg, mixed": {
			chosen: []recipient{alice, bob}, pqCapable: true,
			want: "Post-quantum: Alice <alice@example.org>  ·  Classical: Bob [2J<bob@example.org>\n",
		},
		"PQ gpg, all post-quantum": {
			chosen: []recipient{alice}, pqCapable: true,
			want: "Post-quantum: Alice <alice@example.org>  ·  Classical: none\n",
		},
		"PQ gpg, all classical": {
			chosen: []recipient{bob}, pqCapable: true,
			want: "Post-quantum: none  ·  Classical: Bob [2J<bob@example.org>\n",
		},
		"PQ gpg, lapsed Kyber subkey falls back": {
			chosen: []recipient{alice, carol}, pqCapable: true,
			want: "Post-quantum: Alice <alice@example.org>  ·  Classical: Carol <carol@example.org>\n" +
				"  Carol <carol@example.org>: post-quantum subkey expired or revoked; falls back to classical.\n",
		},
		"classical gpg, recipient has a PQ subkey it cannot check": {
			chosen: []recipient{bob, dave},
			want: "Post-quantum: none  ·  Classical: Bob [2J<bob@example.org>, Dave <dave@example.org>\n" +
				"  Post-quantum subkey this gpg can't check (needs 2.5.14 or newer): Dave <dave@example.org>\n",
		},
		"long user IDs are truncated": {
			chosen: []recipient{long}, pqCapable: true,
			want: "Post-quantum: " + strings.Repeat("x", 39) + "…  ·  Classical: none\n",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := postQuantumSummary(tc.chosen, tc.pqCapable)

			if got != tc.want {
				t.Errorf("postQuantumSummary =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}
