package signingkeys

// FreeBSD's pkg checks each repository's catalogue against the
// repository's settings (/etc/pkg/*.conf, then /usr/local/etc/pkg/repos/
// *.conf, where a later file can change or turn off a repository of the
// same name):
//
//   - signature_type "fingerprints": the repository sends its key with
//     the catalogue, and pkg accepts it if its SHA-256 fingerprint is in
//     a file in the "trusted" folder under the "fingerprints" folder (and
//     not in the "revoked" one). Those files hold only the fingerprint,
//     so the kind of key cannot be told from the machine;
//   - signature_type "pubkey": the key itself is in the file "pubkey"
//     names (PEM);
//   - no signature_type (or "none"): the catalogue is not checked at all.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// PkgRepositories is what pkg's settings say about its repositories.
type PkgRepositories struct {
	Keyrings []Keyring
	// Unsigned lists the enabled repositories whose catalogue is not
	// checked (no signature_type, or "none").
	Unsigned []string
}

// PkgKeyrings reads pkg's repository settings. version is the system's
// version ("15.1-RELEASE"), for ${VERSION_MAJOR} in folder names.
func PkgKeyrings(root, version string) PkgRepositories {
	settings := map[string]map[string]string{} // repository: setting: value
	order := []string{}
	for _, pattern := range []string{"etc/pkg/*.conf", "usr/local/etc/pkg/repos/*.conf"} {
		files, _ := filepath.Glob(filepath.Join(root, pattern))
		sort.Strings(files)
		for _, file := range files {
			// Sorted, so that the repositories of a key are listed in the
			// same order on every run.
			repositories := readPkgConf(file)
			for _, name := range slices.Sorted(maps.Keys(repositories)) {
				values := repositories[name]
				if settings[name] == nil {
					settings[name] = map[string]string{}
					order = append(order, name)
				}
				for key, value := range values {
					settings[name][key] = value
				}
			}
		}
	}

	major, minor, _ := strings.Cut(strings.SplitN(version, "-", 2)[0], ".")
	variables := map[string]string{"VERSION_MAJOR": major, "VERSION_MINOR": minor}

	result := PkgRepositories{}
	byPath := map[string][]string{} // a fingerprint file or key file: the repositories using it
	for _, name := range order {
		values := settings[name]
		if enabled := strings.ToLower(values["enabled"]); enabled == "no" || enabled == "false" {
			continue
		}
		switch strings.ToLower(values["signature_type"]) {
		case "fingerprints":
			folder := expand(values["fingerprints"], variables)
			revoked := map[string]bool{}
			for _, file := range globFiles(filepath.Join(root, folder, "revoked", "*")) {
				revoked[readFingerprint(file)] = true
			}
			for _, file := range globFiles(filepath.Join(root, folder, "trusted", "*")) {
				if fingerprint := readFingerprint(file); fingerprint != "" && !revoked[fingerprint] {
					path := machinePath(root, file)
					byPath[path] = appendNew(byPath[path], name)
				}
			}
		case "pubkey":
			path := expand(values["pubkey"], variables)
			byPath[path] = appendNew(byPath[path], name)
		default:
			result.Unsigned = append(result.Unsigned, name)
		}
	}
	paths := []string{}
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		keyring := Keyring{Manager: "pkg", Path: path, Repositories: byPath[path]}
		if strings.Contains(path, "/trusted/") {
			keyring.Fingerprint = readFingerprint(filepath.Join(root, path))
		}
		result.Keyrings = append(result.Keyrings, keyring)
	}
	return result
}

// readPkgConf reads a pkg settings file. They are in UCL, of which only
// the simple forms pkg's own files and its manual use are read:
//
//	FreeBSD: {
//	  url: "pkg+https://pkg.FreeBSD.org/${ABI}/quarterly",
//	  signature_type: "fingerprints",
//	  fingerprints: "/usr/share/keys/pkg",
//	  enabled: yes
//	}
//	FreeBSD: { enabled: no }
func readPkgConf(file string) map[string]map[string]string {
	data, err := regularfile.Read(file)
	if err != nil {
		return nil
	}
	repositories := map[string]map[string]string{}
	current := ""
	setting := func(text string) {
		key, value, found := strings.Cut(text, ":")
		if !found {
			key, value, found = strings.Cut(text, "=")
		}
		if found && current != "" {
			value = strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), ",")), `"`)
			repositories[current][strings.ToLower(strings.TrimSpace(key))] = value
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A repository starts with its name, a plain word, and "{":
		// "FreeBSD: {", or all on one line. (A "{" after anything else
		// is part of a value, as in "${ABI}".)
		name, inside, found := strings.Cut(line, "{")
		if name = strings.Trim(name, ` :"`); found && name != "" && !strings.ContainsAny(name, ` :"$`) {
			current = name
			if repositories[current] == nil {
				repositories[current] = map[string]string{}
			}
			inside, closed := strings.CutSuffix(strings.TrimSpace(inside), "}")
			for _, part := range strings.Split(inside, ",") {
				if strings.TrimSpace(part) != "" {
					setting(part)
				}
			}
			if closed {
				current = ""
			}
			continue
		}
		if strings.HasPrefix(line, "}") {
			current = ""
			continue
		}
		setting(line)
	}
	return repositories
}

// readFingerprint reads a pkg fingerprint file:
//
//	function: "sha256"
//	fingerprint: "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"
func readFingerprint(file string) string {
	data, err := regularfile.Read(file)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "fingerprint:"); found {
			return strings.Trim(strings.TrimSpace(value), `",`)
		}
	}
	return ""
}

// globFiles lists the regular files matching a pattern.
func globFiles(pattern string) []string {
	matches, _ := filepath.Glob(pattern)
	files := []string{}
	for _, match := range matches {
		if info, err := os.Stat(match); err == nil && info.Mode().IsRegular() {
			files = append(files, match)
		}
	}
	return files
}

// ReadPEMPublicKey describes a public key in a PEM file ("-----BEGIN
// PUBLIC KEY-----", as pkg's "pubkey" files are).
func ReadPEMPublicKey(data []byte) (algorithm string, bits int, curve string, err error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return "", 0, "", errors.New("no PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", 0, "", err
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), "", nil
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name, nil
	case ed25519.PublicKey:
		return "Ed25519", 256, "", nil
	}
	return "", 0, "", errors.New("a kind of key not known here")
}
