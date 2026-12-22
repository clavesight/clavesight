package openssh

// What the server's settings and the client's share: reading the names a
// setting allows, judging a key exchange list, and reading certificate
// authority keys.

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// allowedNames lists the algorithm names in a setting such as
// HostKeyAlgorithms, leaving out a leading "+", "-" or "^" and the names
// that come from the crypto policy (already listed there). Names with
// wildcards are kept as written, with no primitives.
func allowedNames(setting, setIn string, primitives func(string) []string) []settingreport.Algorithm {
	names := []settingreport.Algorithm{}
	if strings.HasPrefix(setIn, "/etc/crypto-policies/") || strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, settingreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// symmetricNames lists the names in a Ciphers or MACs setting, leaving out
// a leading "+" or "^" (names added to the default, or put first). A "-"
// setting removes names from the default, so it lists none. Unlike the
// key exchange names, those from the crypto policy are listed here too, as
// the crypto policy section does not show ciphers and MACs.
func symmetricNames(setting string, primitives func(string) []string) []settingreport.Algorithm {
	names := []settingreport.Algorithm{}
	if strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, settingreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// isPQKex says whether a key exchange name is a post-quantum one.
func isPQKex(name string) bool {
	return catalogue.HasKEM(sshreport.KeyExchangePrimitives(name))
}

// kexAnswer judges a KexAlgorithms setting. version is the server's ("" if
// not known), needed when sshd's default list is part of the answer: no
// setting, or one starting "+" (add to the default), "^" (put first) or
// "-" (remove from it; these may use wildcards). restsOn are the
// post-quantum algorithms of the key exchanges that make it ready.
func kexAnswer(setting, version string) (answer, why string, restsOn []string) {
	operator := ""
	if setting != "" && strings.ContainsRune("+-^", rune(setting[0])) {
		operator, setting = setting[:1], setting[1:]
	}
	names := []string{}
	for _, name := range strings.Split(setting, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	matches := func(kex string) bool {
		return slices.ContainsFunc(names, func(pattern string) bool {
			ok, _ := path.Match(pattern, kex)
			return ok
		})
	}

	// A list, or an addition, that names a post-quantum one: no need to
	// know the default.
	if operator != "-" {
		allowed := []string{}
		for _, name := range names {
			if isPQKex(name) {
				allowed = append(allowed, name)
			}
		}
		for _, kex := range catalogue.OpenSSHKeyExchanges { // wildcards
			if matches(kex.Name) && !slices.Contains(allowed, kex.Name) {
				allowed = append(allowed, kex.Name)
			}
		}
		if len(allowed) > 0 {
			return hostreport.ReadyYes, "`KexAlgorithms` allows " + strings.Join(allowed, ", "), postQuantumOf(allowed)
		}
		if operator == "" && len(names) > 0 {
			return hostreport.ReadyNo, "`KexAlgorithms` lists no post-quantum key exchange", nil
		}
	}

	if !vercmp.Readable(version) {
		return hostreport.ReadyUnknown, "sshd's default key exchanges apply, and its version is not known", nil
	}
	left := []string{}
	for _, kex := range catalogue.OpenSSHKeyExchanges {
		if kex.In(version) && !(operator == "-" && matches(kex.Name)) {
			left = append(left, kex.Name)
		}
	}
	switch {
	case len(left) > 0:
		return hostreport.ReadyYes, "sshd's default key exchanges include " + strings.Join(left, ", "), postQuantumOf(left)
	case operator == "-" && vercmp.AtLeast(version, 9, 0):
		return hostreport.ReadyNo, "`KexAlgorithms` removes every post-quantum key exchange", nil
	}
	return hostreport.ReadyNo, "post-quantum key exchange on by default only from OpenSSH 9.0", nil
}

// postQuantumOf gives the post-quantum algorithms in key exchanges, each once.
func postQuantumOf(names []string) []string {
	found := []string{}
	for _, name := range names {
		for _, primitive := range sshreport.KeyExchangePrimitives(name) {
			if catalogue.IsKEM(primitive) && !slices.Contains(found, primitive) {
				found = append(found, primitive)
			}
		}
	}
	return found
}

// windowsKexAnswer judges Microsoft's build, which got post-quantum key
// exchange later than other OpenSSH: 9.5, as shipped with Windows Server
// 2025, offers none (checked with a network scan, although the program
// holds the name of one), and the Windows port (github.com/PowerShell/
// Win32-OpenSSH) added mlkem768x25519-sha256 and sntrup761x25519-sha512 in
// 10.0: both its 10.0 and 10.4 previews offer them by default (checked
// with network scans).
func windowsKexAnswer(setting, version string) (answer, why string, restsOn []string) {
	if vercmp.Readable(version) && !catalogue.WindowsOpenSSHIsPQ(version) {
		return hostreport.ReadyNo, "Microsoft's OpenSSH has post-quantum key exchange only from 10.0", nil
	}
	return kexAnswer(setting, version)
}

// readAuthorityKeys reads a file of certificate authority keys: sshd's
// TrustedUserCAKeys (one key per line, like authorized_keys) or a known
// hosts file, where the authorities are the lines that start with
// "@cert-authority" followed by a host pattern. Other lines of a known hosts
// file (plain host keys, "@revoked") are not authorities and are left out.
func readAuthorityKeys(root, file string, knownHosts bool) []opensshreport.AuthorityKey {
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		if knownHosts && os.IsNotExist(err) {
			return nil // most machines have no such file
		}
		return []opensshreport.AuthorityKey{{File: file, Algorithm: settingreport.Algorithm{Primitives: []string{}}, Note: "could not read " + file}}
	}
	keys := []opensshreport.AuthorityKey{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts := ""
		if knownHosts {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "@cert-authority" {
				continue
			}
			hosts, line = fields[1], strings.Join(fields[2:], " ")
		}
		authority := opensshreport.AuthorityKey{File: file, Hosts: hosts, Algorithm: settingreport.Algorithm{Primitives: []string{}}}
		report, ok := sshkey.ParseFile([]byte(line))
		if !ok {
			authority.Note = "a line in " + file + " holds no key Clavesight understands"
			keys = append(keys, authority)
			continue
		}
		authority.Type, authority.Kind, authority.Bits, authority.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		authority.SHA256Fingerprint = report.SHA256Fingerprint
		authority.Algorithm = settingreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, int(report.Bits), report.Curve))}
		keys = append(keys, authority)
	}
	return keys
}
