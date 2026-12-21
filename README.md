# cryptosis

Menu-driven terminal front-end for [GnuPG](https://gnupg.org).

cryptosis implements no cryptography: every operation runs the system `gpg`, shown in full and confirmed first. Passphrases go only through gpg-agent's pinentry.

- **Keys:** list, generate, import (previewed), show on screen, export, delete, expiry, owner trust, revocation cert
- **Encrypt & decrypt:** pasted text, clipboard, any file (binary, large files streamed), or a file picked from your PGP directory; optional signing; signatures reported on decrypt
- **Sign & verify:** detached, cleartext or inline signatures
- **Keyserver / WKD:** fetch, search, publish
- **Post-quantum:** Kyber encryption subkeys where gpg supports them (see [below](#post-quantum-encryption))

## Requirements

- Linux or macOS, amd64/arm64
- GnuPG ≥ 2.2.17 with a working pinentry; post-quantum encryption needs ≥ 2.5.14
- Clipboard: `pbcopy`, `wl-copy`, `xclip` or `xsel`

## Install

None of these install gpg or pinentry; bring your own.

One line, either:

```sh
# Go: builds from source; the module is checked against the public checksum database (sum.golang.org)
go install github.com/turiya-fps/cryptosis/cmd/cryptosis@latest

# Script: prebuilt binary, sha256-checked (and signature-checked if cosign is installed; see below)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/turiya-fps/cryptosis/main/install.sh | bash
```

To pin a version: `@v0.3.1` instead of `@latest`, or `… | CRYPTOSIS_VERSION=v0.3.1 bash`.

**Homebrew** (macOS/Linux; builds from the source archive listed in the release's signed `checksums.txt`):

```sh
brew install turiya-fps/tap/cryptosis
```

**Release binaries**, verified by hand: download the archive for your platform plus `checksums.txt` and `checksums.txt.sigstore.json` from [Releases](https://github.com/turiya-fps/cryptosis/releases), then:

```sh
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 …
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/turiya-fps/cryptosis/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
gh attestation verify --repo turiya-fps/cryptosis cryptosis_<version>_<os>_<arch>.tar.gz
```

macOS binaries are not notarized; browser downloads need `xattr -d com.apple.quarantine cryptosis` (curl downloads don't).

Builds are reproducible: `go version -m cryptosis` shows the Go version to rebuild the tag with.

**Install script details:** installs to `~/.local/bin`. Env: `CRYPTOSIS_VERSION` (pin tag), `CRYPTOSIS_INSTALL_DIR`, `CRYPTOSIS_REQUIRE_COSIGN=1`.

The sha256 check proves integrity only. Authenticity needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/): if installed, the script verifies `checksums.txt` was signed by this repo's release workflow. With `CRYPTOSIS_REQUIRE_COSIGN=1` it refuses to install without that check, which makes it equivalent to the manual steps above apart from `gh attestation verify`.

## Usage

Run `cryptosis` in a terminal (piped I/O is refused). Settings live in `~/.config/cryptosis/config.json` (or `$XDG_CONFIG_HOME`): keyserver (default keys.openpgp.org), clipboard auto-clear, key defaults, armor, accessible mode, PGP file directory (browsed from Encrypt & decrypt, where dotfiles and symlinks are not listed; default folder for key exports, revocation certificates and saved results), and whether every recipient must have a post-quantum subkey (`requirePostQuantumRecipients`, off).

Once the output outgrows the window, a short header stays at the top. In any form, PgUp/PgDn and the mouse wheel scroll back through the output, and any other key returns to the form. Hold Shift (Option on macOS) to select text with the mouse.

## Post-quantum encryption

Ciphertext recorded today could be decrypted by a future quantum computer. GnuPG ≥ 2.5.14 adds composite Kyber + X25519 encryption subkeys (`ky768_cv25519`); cryptosis uses them wherever it can. This protects encryption only: GnuPG has no post-quantum signatures.

- **Check:** main menu → *gpg & post-quantum* shows whether your gpg supports it and which of your keys have a post-quantum subkey.
- **Get it** (as of 2026-12): macOS `brew upgrade gnupg` (GPG Suite ships 2.2); Alpine edge; Debian, Ubuntu, Fedora and Arch have no 2.5 package yet, so build from the signed source on gnupg.org, or wait. Passphrase (symmetric) encryption is AES-256 and already resists quantum attacks.
- **Keys:** new keys get a post-quantum subkey next to the X25519 one. For an existing key, use *Add post-quantum subkey* (fingerprint unchanged), then re-publish it. keys.openpgp.org strips post-quantum subkeys, so share the key by WKD or export.
- **Encrypting:** a recipient's post-quantum subkey is used even when a newer classical one exists; recipients without one get classical encryption, and the preview lists who gets which. `requirePostQuantumRecipients` refuses unless every recipient, you included, has a valid post-quantum subkey.
- **Older gpg:** gpg 2.4 encrypts to such keys with the classical subkey, and a secret key restored there loses its post-quantum subkey; gpg 2.2 can't import them. Exporting or showing a public key offers a compatible version without the post-quantum subkey.
- **Interop:** GnuPG follows LibrePGP, not RFC 9980. Sequoia, OpenPGP.js and Proton can't use these subkeys.

## Security model

Goal: no more attack surface than typing the gpg commands yourself. Trusted: gpg, gpg-agent, pinentry, OS, your account.

- No shell; typed operations only; positional args after `--`
- Every command previewed, including post-quantum subkey pins (`--recipient <fpr>!`) and `--require-pqc-encryption`; secret export/delete need the typed fingerprint
- Warns on risky `gpg.conf` options (`always-trust`, `encrypt-to`, `pinentry-mode loopback`…)
- Untrusted text (UIDs, keyserver data, plaintext) stripped of control/ANSI/bidi characters; plaintext shown on a cleared screen, cleared again after Enter
- Session runs on the terminal's alternate screen, left on every exit (Quit, error, Ctrl-C, SIGTERM, SIGHUP): no banner, key lists, fingerprints or gpg output left in the terminal or its scrollback, and pending clipboard clears still run. While a form is open, PgUp/PgDn and the mouse wheel scroll back through the session's output, which is kept in memory for this session only. Decrypted text shown on screen is never kept, so it can't be scrolled back to. Accessible mode stays on the normal screen, so its output stays in the terminal
- Typing outside a form isn't shown: echo is off on the alternate screen and during every gpg run (accessible mode included), and what was typed during a run is discarded after it. A passphrase typed into the terminal by mistake is neither shown nor read by the next prompt. A pinentry window may open without focus (Wayland), so cryptosis says to type there
- Imports: read once, previewed with `show-only`, same bytes imported; fetched keys must match the fingerprint or email asked for
- No expired/revoked recipients; unverified ones only if enabled, flagged per use
- Per-signature verify report; clearsign warns about unsigned surrounding text
- Output via temp file + rename on success; no silent overwrite
- Core dumps off; text ops use pipes, no temp files
- Network only on keyserver actions: HTTPS, timeouts, size caps; no telemetry or auto-update

Limits: anything running as your user can reach your keys; clipboard is readable by other apps (and macOS Universal Clipboard); keyserver keys are unverified claims—check fingerprints.

Vulnerabilities: see [SECURITY.md](SECURITY.md).

## Troubleshooting

- **Ctrl-C ignored at passphrase prompt:** use pinentry's Cancel/Esc.
- **cryptosis seems to hang:** gpg is waiting for a passphrase window that opened behind other windows (seen with `pinentry-gnome3` on KDE Wayland); look there. On KDE, `pinentry-program /usr/bin/pinentry-qt` in `~/.gnupg/gpg-agent.conf` may help.
- **Typing not shown, or clicks print escape codes, in the shell after cryptosis was killed (`kill -9`):** run `reset` (`stty sane` fixes only the typing).
- **pinentry "Required environment variable not set":** no terminfo for `$TERM`; install it or use `TERM=xterm-256color`.
- **No passphrase prompt on macOS:** pinentry-mac saved it in Keychain; remove it there.
- **keys.openpgp.org key "no user ID":** owner hasn't verified their address; get the key from them.
- **Post-quantum subkey missing after publishing:** keys.openpgp.org strips it; use WKD or send an export.
- **gpg 2.4 "error computing a keygrip":** one of your keys has a post-quantum subkey (added on gpg 2.5). cryptosis warns and carries on; upgrade gpg to use the subkey.

## Development

```sh
make lint test build
make race fuzz vuln
```

Release: push a `v*` tag (`.github/workflows/release.yml`).

## License

Apache-2.0. Copyright 2026 turiya-fps. See [LICENSE](LICENSE).
