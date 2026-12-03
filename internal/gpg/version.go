package gpg

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MinVersion is the oldest supported gpg: 2.2.17 added --locate-external-keys
// and the signature-spoofing fixes cryptosis relies on.
var MinVersion = Version{Major: 2, Minor: 2, Patch: 17}

// PQMinVersion is the oldest gpg whose Kyber (post-quantum) keys cryptosis
// uses: 2.5.14 added Kyber secret key export, so backups can be restored.
var PQMinVersion = Version{Major: 2, Minor: 5, Patch: 14}

// Version is a gpg release number.
type Version struct {
	Major, Minor, Patch int
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// AtLeast reports whether v >= other.
func (v Version) AtLeast(other Version) bool {
	if v.Major != other.Major {
		return v.Major > other.Major
	}
	if v.Minor != other.Minor {
		return v.Minor > other.Minor
	}
	return v.Patch >= other.Patch
}

// ParseVersion reads the first line of `gpg --version`, e.g. "gpg (GnuPG) 2.4.4"
// or "gpg (GnuPG/MacGPG2) 2.2.41". Suffixes like "-beta" or "+git" are ignored.
func ParseVersion(output []byte) (Version, error) {
	firstLine, _, _ := bytes.Cut(output, []byte("\n"))
	fields := strings.Fields(string(firstLine))
	if len(fields) < 3 || fields[0] != "gpg" || !strings.HasPrefix(fields[1], "(GnuPG") {
		return Version{}, fmt.Errorf("unrecognised gpg version line %q", firstLine)
	}
	parts := strings.SplitN(fields[len(fields)-1], ".", 3)
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("unrecognised gpg version %q", fields[len(fields)-1])
	}
	numbers := make([]int, 3)
	for i, part := range parts {
		n, err := strconv.Atoi(leadingDigits(part))
		if err != nil {
			return Version{}, fmt.Errorf("unrecognised gpg version %q", fields[len(fields)-1])
		}
		numbers[i] = n
	}
	return Version{Major: numbers[0], Minor: numbers[1], Patch: numbers[2]}, nil
}

func leadingDigits(s string) string {
	end := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	if end == -1 {
		return s
	}
	return s[:end]
}

// Capabilities are optional gpg features. Options are detected from
// --dump-options rather than inferred from version numbers.
type Capabilities struct {
	QuickSetOwnertrust bool
	// PostQuantum is set when gpg can create, use and back up Kyber
	// encryption subkeys: its build lists Kyber and it is PQMinVersion or newer.
	PostQuantum bool
}

// ParseCapabilities reads `gpg --dump-options` output (one option per line).
func ParseCapabilities(dumpOptions []byte) Capabilities {
	options := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(dumpOptions))
	for scanner.Scan() {
		options[strings.TrimSpace(scanner.Text())] = true
	}
	return Capabilities{QuickSetOwnertrust: options["--quick-set-ownertrust"]}
}

// ParsePubkeyAlgos returns the public-key algorithm names on the "Pubkey:"
// line of `gpg --version` output, including any indented continuation lines.
func ParsePubkeyAlgos(versionOutput []byte) []string {
	var algos []string
	inPubkey := false
	scanner := bufio.NewScanner(bytes.NewReader(versionOutput))
	for scanner.Scan() {
		line := scanner.Text()
		rest, isPubkey := strings.CutPrefix(line, "Pubkey:")
		isContinuation := inPubkey && strings.HasPrefix(line, " ")
		if !isPubkey && !isContinuation {
			inPubkey = false
			continue
		}
		if isContinuation {
			rest = line
		}
		inPubkey = true
		for name := range strings.SplitSeq(rest, ",") {
			if name = strings.TrimSpace(name); name != "" {
				algos = append(algos, name)
			}
		}
	}
	return algos
}

// postQuantumCapable applies the capability rule: Kyber in the build, and a
// version whose Kyber keys can be exported and restored.
func postQuantumCapable(version Version, pubkeyAlgos []string) bool {
	return version.AtLeast(PQMinVersion) && slices.Contains(pubkeyAlgos, "Kyber")
}

// Info describes the gpg installation cryptosis is driving.
type Info struct {
	Bin          string
	Version      Version
	Capabilities Capabilities
}

// Probe runs read-only gpg commands to detect version and capabilities, and
// rejects versions older than MinVersion.
func (r *Runner) Probe(ctx context.Context) (Info, error) {
	versionResult, err := r.runRequiringSuccess(ctx, VersionCommand())
	if err != nil {
		return Info{}, err
	}
	version, err := ParseVersion(versionResult.Stdout)
	if err != nil {
		return Info{}, err
	}
	if !version.AtLeast(MinVersion) {
		return Info{}, fmt.Errorf("gpg %s is too old; cryptosis needs %s or newer", version, MinVersion)
	}

	optionsResult, err := r.runRequiringSuccess(ctx, DumpOptionsCommand())
	if err != nil {
		return Info{}, err
	}
	capabilities := ParseCapabilities(optionsResult.Stdout)
	capabilities.PostQuantum = postQuantumCapable(version, ParsePubkeyAlgos(versionResult.Stdout))
	return Info{Bin: r.bin, Version: version, Capabilities: capabilities}, nil
}

func (r *Runner) runRequiringSuccess(ctx context.Context, c Command) (Result, error) {
	result, err := r.Run(ctx, c)
	if err != nil {
		return result, err
	}
	if !result.Succeeded() {
		return result, fmt.Errorf("%s: gpg exited with code %d", c.Label(), result.ExitCode)
	}
	return result, nil
}
