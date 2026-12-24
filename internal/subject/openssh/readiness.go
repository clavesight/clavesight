package openssh

// Judging a key exchange list, for the server, the client and both in containers.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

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
			if MatchesAny(names, kex.Name) && !slices.Contains(allowed, kex.Name) {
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
		if kex.In(version) && !(operator == "-" && MatchesAny(names, kex.Name)) {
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

// MatchesAny says whether a name matches any of the patterns (which may use
// "*" and "?"). One that starts with "!" is an exception: a name that matches
// it matches none of them.
func MatchesAny(patterns []string, name string) bool {
	matches := false
	for _, pattern := range patterns {
		pattern, except := strings.CutPrefix(strings.TrimSpace(pattern), "!")
		if ok, _ := path.Match(pattern, name); ok {
			if except {
				return false
			}
			matches = true
		}
	}
	return matches
}
