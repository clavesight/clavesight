package catalogue

import (
	"slices"

	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// SSH libraries of programs in Python, JavaScript, Ruby, PHP and .NET. What each
// offers was measured on 2026-12-26, by connecting to an OpenSSH server that wrote it down:
// every release from the first that knows ML-KEM, and those just before it.
//
//   - Paramiko 5.1 and AsyncSSH 2.24 take it from the Python package "cryptography", which
//     has had it from version 48 (47 has the names, and does not do it), with OpenSSL 3.5;
//   - AsyncSSH 2.18 to 2.23 have it only with liboqs;
//   - ssh2 2.0 takes it from Node.js: 24 has it, and 20 does not;
//   - Net::SSH 8.3 takes it from its add-on net-ssh-ext, or from a new "openssl" gem;
//   - SSH.NET has it from 2025.0, and offers it first;
//   - phpseclib has none: 1.0.23, 2.0.47, 3.0.60 and 4.0.5 were looked at.
//
// The last two do their own arithmetic, so the names in the file settle it, whatever the
// version.

// The names of these libraries.
const (
	Paramiko  = "Paramiko"
	AsyncSSH  = "AsyncSSH"
	NodeSSH2  = "ssh2"
	NetSSH    = "Net::SSH"
	SSHNET    = "SSH.NET"
	PHPSecLib = "phpseclib"
)

// PythonCryptography is the Python package that the first two use, as in Evidence.BuiltWith.
const PythonCryptography = "cryptography"

// Offer is whether a library offers ML-KEM.
type Offer int

const (
	OfferUnknown Offer = iota
	OfferNo
	OfferYes
	// OfferWithLiboqs: only if liboqs is on the machine.
	OfferWithLiboqs
)

// IsSSHLibrary says whether a name is that of one of these libraries.
func IsSSHLibrary(name string) bool { return sshLibraryRules[name].upgrade != "" }

// sshLibraryRules are the rules above.
var sshLibraryRules = map[string]struct {
	since   []int  // the first version with ML-KEM; nil if the file tells
	from    string // where it comes from, for one whose version does not settle it
	upgrade string // what to do about one without
}{
	Paramiko:  {[]int{5, 1}, "", "upgrade it to 5.1 or later, with version 48 or later of the Python package `cryptography`"},
	AsyncSSH:  {[]int{2, 24}, "", "upgrade it to 2.24 or later, with version 48 or later of the Python package `cryptography`"},
	NodeSSH2:  {[]int{2, 0}, "it has ML-KEM if the Node.js that runs it does (Node.js 24 does, and 20 does not)", "upgrade it to 2.0 or later, and run it on Node.js 24 or later"},
	NetSSH:    {[]int{8, 3}, "it has ML-KEM if the gem `net-ssh-ext` is installed, or a new enough `openssl` gem", "upgrade it to 8.3 or later, and install the gem `net-ssh-ext`"},
	SSHNET:    {nil, "", "upgrade the program it came with to one that has SSH.NET 2025.0 or later"},
	PHPSecLib: {nil, "", "no release has it yet"},
}

// SSHLibraryOffer says whether one of these libraries offers ML-KEM, and why, with what to
// do if it does not.
func SSHLibraryOffer(seen Evidence) (offer Offer, why string) {
	rule := sshLibraryRules[seen.Name]
	switch {
	case rule.since == nil && slices.Contains(seen.FoundInFile, MLKEM):
		return OfferYes, "offers mlkem768x25519-sha256 first"
	case seen.Name == PHPSecLib:
		return OfferNo, "this library has no post-quantum key exchange yet: the newest release that Clavesight's authors looked at, 4.0.5 of December 2026, has none"
	case rule.since == nil:
		return OfferNo, "this version has no ML-KEM. To fix: " + rule.upgrade
	case !vercmp.Readable(seen.Version):
		return OfferUnknown, "version not known"
	case !vercmp.AtLeast(seen.Version, rule.since...):
		if seen.Name == AsyncSSH && vercmp.AtLeast(seen.Version, 2, 18) {
			return OfferWithLiboqs, "before 2.24 it has ML-KEM only with the library liboqs. To fix: " + rule.upgrade
		}
		return OfferNo, "this version has no ML-KEM. To fix: " + rule.upgrade
	case rule.from != "":
		return OfferUnknown, rule.from
	}
	cryptography, _ := Built(seen.BuiltWith, PythonCryptography)
	openSSL, _ := Built(seen.BuiltWith, "OpenSSL")
	const needs = "the Python package `cryptography`"
	switch {
	case !vercmp.Readable(cryptography):
		return OfferUnknown, "it has ML-KEM if " + needs + " does, which was not found beside it"
	case !vercmp.AtLeast(cryptography, 48):
		return OfferNo, "it takes ML-KEM from " + needs + ", and version " + cryptography + " of that has none. To fix: upgrade that to 48 or later"
	case openSSL == "":
		return OfferUnknown, "it has ML-KEM if the OpenSSL that " + needs + " uses is 3.5 or later"
	case !vercmp.AtLeast(openSSL, 3, 5):
		return OfferNo, "it takes ML-KEM from " + needs + ", which was built with OpenSSL " + openSSL + ". To fix: use one built with OpenSSL 3.5 or later"
	}
	return OfferYes, "offers mlkem768x25519-sha256 first"
}

// sshLibrary is Of for these libraries. They have no primitive, as Erlang's SSH has none:
// the readiness part says all there is to say.
func sshLibrary(seen Evidence) Abilities {
	can := Abilities{Capabilities: []string{}, Primitives: []string{}}
	if offer, _ := SSHLibraryOffer(seen); offer == OfferYes {
		can.Capabilities = append(can.Capabilities, MLKEM)
	}
	return can
}
