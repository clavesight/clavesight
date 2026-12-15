// Package openssh is the OpenSSH settings subject (see package subject):
// what the machine's own OpenSSH client (ssh_config) allows, and whether it
// offers a post-quantum key exchange.
//
// This file holds what the server's settings share with the client's. The
// server is still read in package hostscan (sshd.go), which uses these
// functions until it becomes a subject too, when they can be made private.
package openssh

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/judge/pqc"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/subject/ssh"
)

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// AllowedNames lists the algorithm names in a setting such as
// HostKeyAlgorithms, leaving out a leading "+", "-" or "^" and the names
// that come from the crypto policy (already listed there). Names with
// wildcards are kept as written, with no primitives.
func AllowedNames(setting, setIn string, primitives func(string) []string) []hostreport.Algorithm {
	names := []hostreport.Algorithm{}
	if strings.HasPrefix(setIn, "/etc/crypto-policies/") || strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, hostreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// SymmetricNames lists the names in a Ciphers or MACs setting, leaving out
// a leading "+" or "^" (names added to the default, or put first). A "-"
// setting removes names from the default, so it lists none. Unlike the
// key exchange names, those from the crypto policy are listed here too, as
// the crypto policy section does not show ciphers and MACs.
func SymmetricNames(setting string, primitives func(string) []string) []hostreport.Algorithm {
	names := []hostreport.Algorithm{}
	if strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, hostreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// The post-quantum key exchanges in sshd's default list, and the version
// each joined it.
var defaultPQKex = []struct {
	name         string
	major, minor int
}{
	{"sntrup761x25519-sha512@openssh.com", 9, 0},
	{"sntrup761x25519-sha512", 9, 9},
	{"mlkem768x25519-sha256", 9, 9},
}

// IsPQKex says whether a key exchange name is a post-quantum one.
func IsPQKex(name string) bool {
	return pqc.HasKEM(sshreport.KeyExchangePrimitives(name))
}

// KexAnswer judges a KexAlgorithms setting. version is the server's ("" if
// not known), needed when sshd's default list is part of the answer: no
// setting, or one starting "+" (add to the default), "^" (put first) or
// "-" (remove from it; these may use wildcards).
func KexAnswer(setting, version string) (string, string) {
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
			if IsPQKex(name) {
				allowed = append(allowed, name)
			}
		}
		for _, kex := range defaultPQKex { // wildcards
			if matches(kex.name) && !slices.Contains(allowed, kex.name) {
				allowed = append(allowed, kex.name)
			}
		}
		if len(allowed) > 0 {
			return hostreport.ReadyYes, "KexAlgorithms allows " + strings.Join(allowed, ", ")
		}
		if operator == "" && len(names) > 0 {
			return hostreport.ReadyNo, "KexAlgorithms lists no post-quantum key exchange"
		}
	}

	if version == "" {
		return hostreport.ReadyUnknown, "sshd's default key exchanges apply, and its version is not known"
	}
	left := []string{}
	for _, kex := range defaultPQKex {
		if libfiles.AtLeast(version, kex.major, kex.minor, 0) && !(operator == "-" && matches(kex.name)) {
			left = append(left, kex.name)
		}
	}
	switch {
	case len(left) > 0:
		return hostreport.ReadyYes, "sshd's default key exchanges include " + strings.Join(left, ", ")
	case operator == "-" && libfiles.AtLeast(version, 9, 0, 0):
		return hostreport.ReadyNo, "KexAlgorithms removes every post-quantum key exchange"
	}
	return hostreport.ReadyNo, "post-quantum key exchange on by default only from OpenSSH 9.0"
}

// WindowsKexAnswer judges Microsoft's build, which got post-quantum key
// exchange later than other OpenSSH: 9.5, as shipped with Windows Server
// 2025, offers none (checked with a network scan, although the program
// holds the name of one), and the Windows port (github.com/PowerShell/
// Win32-OpenSSH) added mlkem768x25519-sha256 and sntrup761x25519-sha512 in
// 10.0: both its 10.0 and 10.4 previews offer them by default (checked
// with network scans).
func WindowsKexAnswer(setting, version string) (string, string) {
	if version != "" && !libfiles.AtLeast(version, 10, 0, 0) {
		return hostreport.ReadyNo, "Microsoft's OpenSSH has post-quantum key exchange only from 10.0"
	}
	return KexAnswer(setting, version)
}

// ReadAuthorityKeys reads a file of certificate authority keys: sshd's
// TrustedUserCAKeys (one key per line, like authorized_keys) or a known
// hosts file, where the authorities are the lines that start with
// "@cert-authority" followed by a host pattern. Other lines of a known hosts
// file (plain host keys, "@revoked") are not authorities and are left out.
func ReadAuthorityKeys(root, file string, knownHosts bool) []hostreport.SSHAuthorityKey {
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		if knownHosts && os.IsNotExist(err) {
			return nil // most machines have no such file
		}
		return []hostreport.SSHAuthorityKey{{File: file, Algorithm: hostreport.Algorithm{Primitives: []string{}}, Note: "could not read " + file}}
	}
	keys := []hostreport.SSHAuthorityKey{}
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
		authority := hostreport.SSHAuthorityKey{File: file, Hosts: hosts, Algorithm: hostreport.Algorithm{Primitives: []string{}}}
		report, ok := ssh.ParsePublicKeyFile([]byte(line))
		if !ok {
			authority.Note = "a line in " + file + " holds no key clavesight understands"
			keys = append(keys, authority)
			continue
		}
		authority.Type, authority.Kind, authority.Bits, authority.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		authority.SHA256Fingerprint = report.SHA256Fingerprint
		authority.Algorithm = hostreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, report.Bits, report.Curve))}
		keys = append(keys, authority)
	}
	return keys
}
