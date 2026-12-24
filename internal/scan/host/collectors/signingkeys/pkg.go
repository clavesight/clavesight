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
	byPath := map[string][]string{}     // a fingerprint file or key file: the repositories using it
	fingerprints := map[string]string{} // what a fingerprint file holds
	for _, name := range order {
		values := settings[name]
		if enabled := strings.ToLower(values["enabled"]); enabled == "no" || enabled == "false" || enabled == "off" || enabled == "0" {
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
					fingerprints[path] = fingerprint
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
		result.Keyrings = append(result.Keyrings,
			Keyring{Manager: "pkg", Path: path, Repositories: byPath[path], Fingerprint: fingerprints[path]})
	}
	return result
}

// readPkgConf reads a pkg settings file. They are in UCL, a loose relative of
// JSON, of which this reads what a repository needs: names with settings in
// braces, "key: value" or "key = value", with or without quotes, ended by a
// comma, a semicolon or the line, and comments:
//
//	FreeBSD: {
//	  url: "pkg+https://pkg.FreeBSD.org/${ABI}/quarterly",
//	  signature_type: "fingerprints",
//	  fingerprints: "/usr/share/keys/pkg",
//	  enabled: yes
//	}
//	FreeBSD { enabled = no; }   # another way to write it
func readPkgConf(file string) map[string]map[string]string {
	data, err := regularfile.Read(file)
	if err != nil {
		return nil
	}
	repositories := map[string]map[string]string{}
	repository, key := "", ""
	depth := 0 // how many braces are open
	inValue := false
	for text := string(data); ; {
		var word string
		var mark byte
		word, mark, text = nextUCL(text, inValue)
		switch {
		case mark == 0 && word == "": // the end
			return repositories
		case mark == '{':
			if depth == 0 && key != "" {
				repository = key
				if repositories[repository] == nil {
					repositories[repository] = map[string]string{}
				}
			}
			depth++
			key, inValue = "", false
		case mark == '}':
			depth = max(0, depth-1)
			if depth == 0 {
				repository = ""
			}
			key, inValue = "", false
		case mark == ':' || mark == '=':
			inValue = true
		case mark == ',' || mark == ';' || mark == '\n':
			// The end of a setting, but not of one whose value has yet to
			// come: "name:" can have its brace on the next line.
			if mark != '\n' {
				key, inValue = "", false
			}
		case inValue:
			if depth == 1 && repository != "" {
				repositories[repository][strings.ToLower(key)] = word
			}
			key, inValue = "", false
		default:
			key = word
		}
	}
}

// nextUCL takes the next word or mark ("{", "}", ":", "=", ",", ";" or the
// line's end) from the front of a UCL text, passing over spaces and comments.
// A word in quotes is given without them, with a quote as its mark, as it can
// be empty. inValue says a value is expected,
// which may hold a ":" or "=" ("https://..."); a "${NAME}" is part of a word.
// At the end of the text there is neither.
func nextUCL(text string, inValue bool) (word string, mark byte, rest string) {
	for text != "" {
		switch {
		case text[0] == ' ' || text[0] == '\t' || text[0] == '\r':
			text = text[1:]
		case text[0] == '#':
			end := strings.IndexByte(text, '\n')
			if end < 0 {
				return "", 0, ""
			}
			text = text[end:]
		case strings.HasPrefix(text, "/*"):
			_, after, found := strings.Cut(text[2:], "*/")
			if !found {
				return "", 0, ""
			}
			text = after
		case text[0] == '"' || text[0] == '\'':
			quoted, after, _ := strings.Cut(text[1:], text[:1])
			return quoted, '"', after
		case strings.IndexByte("{},;\n", text[0]) >= 0, !inValue && (text[0] == ':' || text[0] == '='):
			return "", text[0], text[1:]
		default:
			end := 0
			for end < len(text) {
				if strings.HasPrefix(text[end:], "${") {
					if close := strings.IndexByte(text[end:], '}'); close > 0 {
						end += close + 1
						continue
					}
				}
				if strings.IndexByte(" \t\r\n,;{}", text[end]) >= 0 || !inValue && (text[end] == ':' || text[end] == '=') {
					break
				}
				end++
			}
			// A lone "$" before a brace cannot leave the word empty.
			end = max(end, 1)
			return text[:end], 0, text[end:]
		}
	}
	return "", 0, ""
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
			return strings.Trim(strings.TrimSpace(value), `"',;`)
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
