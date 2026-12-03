package gpg

import (
	"slices"
	"testing"
)

func TestParseVersion(t *testing.T) {
	tests := map[string]Version{
		"gpg (GnuPG) 2.5.24\nlibgcrypt 1.12.4\n": {2, 5, 24},
		"gpg (GnuPG) 2.2.27\n":                   {2, 2, 27},
		"gpg (GnuPG/MacGPG2) 2.2.41\n":           {2, 2, 41},
		"gpg (GnuPG) 2.4.4-unknown\n":            {2, 4, 4},
		"gpg (GnuPG) 2.5.0-beta123\n":            {2, 5, 0},
	}
	for in, want := range tests {
		got, err := ParseVersion([]byte(in))
		if err != nil || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
}

func TestParseVersionRejectsUnknownOutput(t *testing.T) {
	for _, in := range []string{"", "gpg2 something\n", "gpg (GnuPG) 2.x.1\n", "gpg (GnuPG) 2.4\n", "sq 0.38.0\n"} {
		if _, err := ParseVersion([]byte(in)); err == nil {
			t.Errorf("ParseVersion(%q) accepted", in)
		}
	}
}

func TestVersionAtLeast(t *testing.T) {
	tests := []struct {
		v    Version
		want bool
	}{
		{Version{2, 2, 17}, true},
		{Version{2, 2, 16}, false},
		{Version{2, 2, 27}, true},
		{Version{2, 1, 99}, false},
		{Version{2, 4, 0}, true},
		{Version{3, 0, 0}, true},
		{Version{1, 4, 23}, false},
	}
	for _, tc := range tests {
		if got := tc.v.AtLeast(MinVersion); got != tc.want {
			t.Errorf("%v.AtLeast(%v) = %v, want %v", tc.v, MinVersion, got, tc.want)
		}
	}
}

func TestParseCapabilities(t *testing.T) {
	withOwnertrust := ParseCapabilities([]byte("--quick-set-expire\n--quick-set-ownertrust\n"))
	withoutOwnertrust := ParseCapabilities([]byte("--quick-set-expire\n--quick-set-ownertrust-x\n"))

	if !withOwnertrust.QuickSetOwnertrust {
		t.Error("--quick-set-ownertrust not detected")
	}
	if withoutOwnertrust.QuickSetOwnertrust {
		t.Error("--quick-set-ownertrust detected from a different option")
	}
}

func TestParsePubkeyAlgos(t *testing.T) {
	tests := map[string]struct {
		output string
		want   []string
	}{
		"gpg 2.5.22": {
			output: string(readFixture(t, "pq/version-2.5.22.txt")),
			want:   []string{"RSA", "Kyber", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"},
		},
		"gpg 2.4.4": {
			output: string(readFixture(t, "pq/version-2.4.4.txt")),
			want:   []string{"RSA", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"},
		},
		"wrapped onto a continuation line": {
			output: "gpg (GnuPG) 2.5.22\nPubkey: RSA, Kyber,\n        ELG, DSA\nCipher: AES\n",
			want:   []string{"RSA", "Kyber", "ELG", "DSA"},
		},
		"no Pubkey line": {
			output: "gpg (GnuPG) 2.5.22\nCipher: AES\n",
			want:   nil,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := ParsePubkeyAlgos([]byte(tc.output))
			if !slices.Equal(got, tc.want) {
				t.Errorf("ParsePubkeyAlgos = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPostQuantumCapable(t *testing.T) {
	tests := map[string]struct {
		fixture string
		want    bool
	}{
		"2.4.4 has no Kyber":                 {fixture: "pq/version-2.4.4.txt", want: false},
		"2.5.13 is older than PQMinVersion":  {fixture: "pq/version-2.5.13.txt", want: false},
		"2.5.22 with Kyber":                  {fixture: "pq/version-2.5.22.txt", want: true},
		"2.5.22 built without Kyber support": {fixture: "pq/version-2.5.22-no-kyber.txt", want: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			output := readFixture(t, tc.fixture)
			version, err := ParseVersion(output)
			if err != nil {
				t.Fatal(err)
			}
			if got := postQuantumCapable(version, ParsePubkeyAlgos(output)); got != tc.want {
				t.Errorf("postQuantumCapable(%v) = %v, want %v", version, got, tc.want)
			}
		})
	}
}
