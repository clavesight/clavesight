package libraries

// The libraries' readiness: can each TLS stack negotiate ML-KEM, and can
// each SSH library offer a post-quantum key exchange? Each part says why it
// can or cannot, taking into account what a version alone does not show:
//
//   - the crypto policy (Red Hat family): OpenSSL, GnuTLS, NSS and libssh
//     from the distribution use only the groups and key exchanges it lists,
//     so RHEL 9's DEFAULT (no ML-KEM group) stops all of them;
//   - FIPS mode: an OpenSSL that uses its FIPS provider in FIPS mode has
//     only the FIPS provider's algorithms, and the FIPS provider can be older
//     than OpenSSL itself (RHEL 9: 3.0.7, no ML-KEM).
//
// Checked on AlmaLinux 10 in FIPS mode (December 2026): OpenSSL 3.5.9 (FIPS
// provider 3.5.9), GnuTLS 3.8.10 and NSS 3.124 all negotiated
// SecP256r1MLKEM768, so FIPS mode alone does not stop GnuTLS or NSS.
//
// The parts are built from the report alone, never from the machine or from
// the policy's classifications, so a saved result gives the same answer
// anywhere and a later version's better rules reach old results.

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/openssh"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var (
	_ subject.Stacked = Finder{}
)

// Stacks gives the readiness parts of the TLS libraries, the SSH clients with
// their own cryptography, and the TLS built into programs.
func (Finder) Stacks(report *hostreport.Report) []subject.StackPart {
	policyTLS := policyAllowsTLSOrSSH(report.CryptoPolicy, "TLS")
	fipsOn := report.FIPSMode.IsYes()
	parts := []subject.StackPart{}

	for _, library := range report.Libraries {
		// The copy inside Python's cryptography package is for
		// cryptography in general: Python's own TLS uses the ssl module's
		// OpenSSL, so it is listed but not counted as a TLS stack.
		if !tlsLibraries[library.Name] || library.Description == softwarereport.InsideCryptography || withoutTLS(library) {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: library.Name, Version: library.UpstreamVersion, What: softwarereport.VersionText(library.Name, library.UpstreamVersion), Path: library.Path, OtherNames: len(library.OtherPaths)}, File: library.Path}
		// Copies found by the disk search are bundled with other software:
		// they follow neither the crypto policy nor (as far as is known)
		// FIPS mode.
		inLibraryFolder := library.FoundBy == "library folder"
		inImage := imagePolicyAnswer(report, library) // containerpolicy.go
		switch {
		case !vercmp.Readable(library.UpstreamVersion) && !catalogue.ByFile(library.Name):
			part.NotKnown("version not known")
		case evidence(library.Name, library.UpstreamVersion, library.LibraryEvidence).Undecided(catalogue.MLKEM):
			part.NotKnown("only its file tells whether it was built with ML-KEM, and that was not read")
		case !slices.Contains(library.Capabilities, catalogue.MLKEM):
			part.NotReady(noMLKEMWhy(library))
		case inLibraryFolder && followsPolicy(report, library) && !libraryPolicyAllows(report.CryptoPolicy, library.Name, policyTLS).allowed:
			part.NotReadyBySettings(libraryPolicyAllows(report.CryptoPolicy, library.Name, policyTLS).why)
		case inImage.said && !inImage.allowed:
			part.NotReadyBySettings(inImage.why)
		case inLibraryFolder && library.Name == "OpenSSL" && fipsOn && usesFIPSProvider(report, library):
			part.PostQuantum, part.Why = fipsProviderAnswer(report, library)
		case library.Name == "GnuTLS" && !(inLibraryFolder && followsPolicy(report, library)) && !inImage.said && !inImage.differ:
			// GnuTLS has its ML-KEM groups but none in its default
			// priorities, so without a crypto policy that adds them it
			// offers none (tried with Arch's 3.8.14, December 2026; the
			// lists in GnuTLS 3.8.8 to 3.8.14's lib/priority.c agree).
			if inLibraryFolder {
				gnuTLSByItsFile(report.GnuTLSConfig, &part)
			} else {
				gnuTLSInImages(report, library, &part) // gnutlsimages.go
			}
		case library.Name == "AWS-LC" && !awsLCOffersMLKEM(library.UpstreamVersion):
			part.NotKnown("has ML-KEM, but offers it by default only from 1.68; before that, only if the program using it asks")
		case library.Name == "Botan" && vercmp.Before(library.UpstreamVersion, 3, 7):
			// Botan 3.6 has the ML-KEM groups, but its default policy
			// leaves them out until 3.7.0 (source of 3.6.0 and 3.7.0;
			// a real handshake with 3.6.1 against a server that
			// required ML-KEM failed, December 2026).
			part.NotKnown("has ML-KEM, but offers it only if the program using it asks")
		case library.Name == "Botan" || library.Name == "wolfSSL":
			// Both list ML-KEM among their groups but send a classical key
			// share, so a server that accepts that share (OpenSSL's default
			// does) agrees a classical exchange; ML-KEM is used only with a
			// server that insists on it (by asking for a retry) or a program
			// that asks for it. Real handshakes against OpenSSL 3.5.10's
			// s_server, December 2026: Botan 3.7.1 and 3.12.0 and wolfSSL
			// 5.8.4 (built with ML-KEM) negotiated x25519 or P-256 with its
			// default groups, and X25519MLKEM768 or SecP256r1MLKEM768 with
			// one that allowed only ML-KEM.
			part.NotKnown("has ML-KEM and lists it, but sends a classical key share first, so a server that accepts it (OpenSSL's default does) agrees no ML-KEM; it is used only with a server that insists, or a program that asks")
		default:
			part.Ready("supports ML-KEM")
			switch {
			case inLibraryFolder && followsPolicy(report, library):
				part.Why += policyAllowsPhrase
				part.RestsOn = libraryPolicyAllows(report.CryptoPolicy, library.Name, policyTLS).restsOn
			case inImage.said:
				part.Why += policyAllowsPhrase
				part.RestsOn = inImage.restsOn
			case inImage.differ:
				part.InImages = answersInImages(report, library, part.Why)
				part.Why += policiesDifferPhrase
			case report.CryptoPolicy != nil:
				// A machine with a crypto policy: say that this copy does
				// not follow it, so a reader does not take its silence for
				// approval.
				part.Why += policyIgnoredPhrase
			}
		}
		switch {
		case library.Description == softwarereport.InsideNode || library.Description == softwarereport.InsideProgram:
			part.What = builtInName(library) // says where it is already
		case library.FoundBy == "disk search":
			part.Bundled = true
		}
		parts = append(parts, part)
	}

	// SSH clients and servers with their own cryptography (libfiles/sshclients.go).
	for _, library := range report.Libraries {
		names := append([]string{library.Path}, library.OtherPaths...)
		judged := slices.ContainsFunc(names, func(path string) bool { return openssh.JudgedByConfig(report, path) })
		server := library.Description == softwarereport.InsideSSHServer
		if (library.Description != softwarereport.InsideSSHClient && !server) || judged {
			continue
		}
		kind := "client"
		if server {
			kind = "server"
		}
		what := softwarereport.VersionText(library.Name, library.UpstreamVersion)
		if !strings.HasSuffix(library.Name, " "+kind) { // "Dropbear client" says it already
			what += " " + kind
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: library.Name, Version: library.UpstreamVersion, Path: library.Path, OtherNames: len(library.OtherPaths), PostQuantum: hostreport.ReadyNo,
			What: what + " (" + filepath.Base(library.Path) + ")",
			Why:  "this " + kind + " has no post-quantum key exchange"}, File: library.Path}
		if server {
			part.Idle = subject.IdleNotKnown // every installed SSH server counts: one command starts it
		}
		if len(library.Capabilities) > 0 {
			part.Ready("has " + strings.Join(library.Capabilities, " and ") + " key exchange")
			part.RestsOn = catalogue.SSHKeyExchangesOf(library.Capabilities)
		}
		parts = append(parts, part)
	}

	// TLS compiled into programs (libfiles/builtin.go).
	for _, library := range report.Libraries {
		if library.Name != catalogue.Rustls && library.Name != "BoringSSL" {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: library.Name, Version: library.UpstreamVersion, Path: library.Path, OtherNames: len(library.OtherPaths), What: builtInName(library)}, File: library.Path}
		switch {
		case slices.Contains(library.Capabilities, catalogue.MLKEM):
			part.Ready("supports ML-KEM" + rustlsProvider(library, ", through "))
		case len(library.Primitives) > 0:
			part.NotReady(noMLKEM(library))
		default:
			part.NotKnown("cannot tell" + rustlsProvider(library, ": built "))
		}
		parts = append(parts, part)
	}
	parts = append(parts, erlangStacks(report)...)
	parts = append(parts, libsshStacks(report)...)
	parts = append(parts, sshLibraryStacks(report)...)
	parts = append(parts, containerPolicyParts(report)...)
	return append(parts, containerGnuTLSParts(report)...)
}

// erlangStacks gives the readiness parts of Erlang's TLS. Its SSH has none, as
// few programs use it (see the catalogue).
//
// Programs do not open the file it was found by, so it counts as used when
// anything of its Erlang is: the program that runs Erlang is in the same folder.
func erlangStacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, library := range report.Libraries {
		if library.Name != catalogue.ErlangTLS {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: library.Name, Version: library.UpstreamVersion, What: softwarereport.VersionText(library.Name, library.UpstreamVersion), Path: library.Path, OtherNames: len(library.OtherPaths)},
			File: softwarereport.ErlangFolder(library.Path), Folder: true}
		seen := evidence(library.Name, library.UpstreamVersion, library.LibraryEvidence)
		switch {
		case seen.Undecided(catalogue.MLKEM):
			part.NotKnown("depends on the OpenSSL that Erlang was built with, which could not be told")
		case catalogue.Of(seen).PrefersClassical():
			part.NotKnown("has ML-KEM, but puts the classical groups first until Erlang 29, so most connections agree a classical one unless the program using it changes the order")
		case slices.Contains(library.Capabilities, catalogue.MLKEM):
			part.Ready("offers X25519MLKEM768 first by default")
		case vercmp.AtLeast(library.UpstreamVersion, 11, 5):
			part.NotReady("no ML-KEM: this Erlang was built with an OpenSSL older than 3.5")
		default:
			part.NotReady("no ML-KEM before Erlang 28.3 (its ssl " + catalogue.Since(library.Name, catalogue.MLKEM) + ")")
		}
		parts = append(parts, part)
	}
	return parts
}

// libsshStacks gives the readiness parts of libssh.
func libsshStacks(report *hostreport.Report) []subject.StackPart {
	policySSH := policyAllowsTLSOrSSH(report.CryptoPolicy, "SSH")
	parts := []subject.StackPart{}
	for _, library := range report.Libraries {
		if library.Name != "libssh" {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: library.Name, Version: library.UpstreamVersion, What: softwarereport.VersionText("libssh", library.UpstreamVersion), Path: library.Path, OtherNames: len(library.OtherPaths)}, File: library.Path}
		switch {
		case !vercmp.Readable(library.UpstreamVersion) && !slices.Contains(library.Capabilities, catalogue.MLKEM):
			part.NotKnown("version not known")
		case !slices.Contains(library.Capabilities, catalogue.MLKEM):
			part.NotReady("libssh has post-quantum key exchange only from " + catalogue.Since(library.Name, catalogue.MLKEM))
		case imagePolicyAnswer(report, library).said:
			allows := imagePolicyAnswer(report, library)
			if part.Ready(allows.why); !allows.allowed {
				part.NotReadyBySettings(allows.why)
			}
			part.RestsOn = allows.restsOn
		case report.CryptoPolicy != nil && library.Package != nil && !libraryPolicyAllows(report.CryptoPolicy, "libssh", policySSH).allowed:
			part.NotReadyBySettings(libraryPolicyAllows(report.CryptoPolicy, "libssh", policySSH).why)
		case report.CryptoPolicy != nil && report.CryptoPolicy.LibsshSet && library.Package != nil:
			allows := libraryPolicyAllows(report.CryptoPolicy, "libssh", policySSH)
			part.Ready(allows.why)
			part.RestsOn = allows.restsOn
		default:
			part.Ready("has mlkem768x25519-sha256 and sntrup761x25519-sha512")
			if imagePolicyAnswer(report, library).differ {
				part.InImages = answersInImages(report, library, part.Why)
				part.Why += policiesDifferPhrase
			}
		}
		part.Bundled = library.FoundBy == "disk search"
		parts = append(parts, part)
	}
	return parts
}

// sshLibraryStacks gives the readiness parts of the SSH libraries for Python, Node.js,
// Ruby, PHP and .NET. A program closes such a file as soon as it has read it, so whether one is in use
// cannot be seen.
func sshLibraryStacks(report *hostreport.Report) []subject.StackPart {
	liboqs := slices.ContainsFunc(report.Libraries, func(l softwarereport.Library) bool { return l.Name == "liboqs" })
	parts := []subject.StackPart{}
	for _, library := range report.Libraries {
		if !catalogue.IsSSHLibrary(library.Name) {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: library.Name, Version: library.UpstreamVersion, What: softwarereport.VersionText(library.Name, library.UpstreamVersion), Path: library.Path, OtherNames: len(library.OtherPaths)},
			File: library.Path, Idle: subject.IdleNotKnown}
		switch offer, why := catalogue.SSHLibraryOffer(evidence(library.Name, library.UpstreamVersion, library.LibraryEvidence)); {
		case offer == catalogue.OfferYes:
			part.Ready(why)
		case offer == catalogue.OfferNo, offer == catalogue.OfferWithLiboqs && !liboqs:
			part.NotReady(why)
		default:
			part.NotKnown(why)
		}
		parts = append(parts, part)
	}
	return parts
}

// withoutTLS says whether a copy of a TLS library takes no part in TLS: it
// has only its cryptography, or that is all its programs use.
// Records from before the NoTLS field have only the description to go by.
func withoutTLS(library softwarereport.Library) bool {
	return hasNoTLS(library) || library.TLSUnused
}

// hasNoTLS says whether a copy of a TLS library has only its cryptography.
func hasNoTLS(library softwarereport.Library) bool {
	return library.NoTLS || library.Description == softwarereport.InsideNoTLS || library.Description == softwarereport.WithoutLibssl
}

// builtInName names a TLS library built into a program's file: "BoringSSL
// in chrome", "OpenSSL 3.1.4 in code-tunnel". The file's name says which
// program it is, so what the program was built from is added only when it
// says something more: an Electron app's own name is not Electron, and
// Electron's version tells which Chromium it has ("BoringSSL in
// claude-desktop (Electron 45.6.1)"); a Node.js that is not called "node"
// is named as Node.js. A Chromium-based browser's name says it already.
func builtInName(library softwarereport.Library) string {
	file := filepath.Base(library.Path)
	name := softwarereport.VersionText(library.Name, library.UpstreamVersion) + " in " + file
	if electron, found := strings.CutPrefix(library.Description, softwarereport.InsideElectron+" "); found {
		name += " (Electron " + electron + ")"
	}
	if library.Description == softwarereport.InsideNode && file != "node" && file != "node.exe" {
		name += " (Node.js)"
	}
	return name
}

// noMLKEM says why a TLS library built into a program has no ML-KEM. For
// rustls the reason is the cryptography library the program was built with,
// whose name alone ("ring") means little to a reader.
func noMLKEM(library softwarereport.Library) string {
	if version, ring := catalogue.Built(library.BuiltWith, catalogue.Ring); ring {
		return strings.Replace("no ML-KEM: built with the ring cryptography library ("+version+"), which has none", " ()", "", 1)
	}
	if _, aws := catalogue.Built(library.BuiltWith, catalogue.AWSLC); aws {
		// The provider can do ML-KEM; it is rustls that does not offer it.
		return "no ML-KEM: this version of rustls is too old to offer it"
	}
	return "no ML-KEM"
}

// rustlsProvider gives the part of a rustls copy's description that
// decides its answer, its cryptography provider, after the words given:
// ", through aws-lc-rs 1.17.1" or ": built with both ring and aws-lc-rs". It is "" for
// anything that is not rustls.
func rustlsProvider(library softwarereport.Library, words string) string {
	provider, found := strings.CutPrefix(library.Description, softwarereport.InsideRust+", with ")
	if !found {
		return ""
	}
	return words + provider
}

// tlsLibraries are the TLS libraries counted. Libgcrypt, Nettle and liboqs
// are building blocks, not TLS stacks, and provider modules belong to
// their OpenSSL.
var tlsLibraries = map[string]bool{"OpenSSL": true, "LibreSSL": true, "GnuTLS": true, "NSS": true,
	"wolfSSL": true, "Mbed TLS": true, "Botan": true, "AWS-LC": true}

// awsLCOffersMLKEM says whether an AWS-LC offers ML-KEM without being asked:
// from 1.68.0 on, but not in its FIPS branches, which are numbered 2 and 3
// (read in the source of 1.67.0, 1.68.0, 4.0.0, 5.0.0 and FIPS 3.0.0; a real
// handshake between two copies of 5.14.0 agreed X25519MLKEM768, December
// 2026).
func awsLCOffersMLKEM(version string) bool {
	fipsBranch := vercmp.Major(version) == 2 || vercmp.Major(version) == 3
	return vercmp.AtLeast(version, 1, 68) && !fipsBranch
}

// policyAnswer is what the crypto policy says about one library, or about
// TLS or SSH in general.
type policyAnswer struct {
	allowed bool
	why     string
	// restsOn are the post-quantum algorithms it allows, nil if there is no
	// crypto policy to say.
	restsOn []string
}

// policyAllowsTLSOrSSH says whether the crypto policy lets TLS (or the SSH
// server) use a post-quantum key exchange, and says why in words. No
// crypto policy allows everything.
func policyAllowsTLSOrSSH(policy *cryptopolicyreport.Policy, protocol string) policyAnswer {
	switch {
	case policy == nil:
		return policyAnswer{allowed: true}
	case protocol == "SSH":
		return listAllows(policy, "", policy.SSHServerKeyExchange, "SSH key exchange")
	}
	return listAllows(policy, "", policy.TLSGroups, "TLS group")
}

// libraryPolicyAllows says whether the crypto policy lets a library use a
// post-quantum key exchange. GnuTLS, NSS and libssh each have their own
// list in the policy, which is used when the policy has one (they need not
// match OpenSSL's: on AlmaLinux 10 libssh has mlkem768x25519-sha256 and
// the OpenSSH server does not). Without one, the answer for OpenSSL (TLS)
// or the OpenSSH server (libssh), given as fallback, stands in.
func libraryPolicyAllows(policy *cryptopolicyreport.Policy, library string, fallback policyAnswer) policyAnswer {
	if policy != nil {
		switch {
		case library != "libssh" && !policy.AllowsTLS13():
			// The scan reads the versions from OpenSSL's file, but the policy
			// writes every library's file from the same setting.
			return noTLS13(policy)
		case library == "GnuTLS" && policy.GnuTLSSet:
			return listAllows(policy, "GnuTLS ", policy.GnuTLSGroups, "TLS group")
		case library == "NSS" && policy.NSSSet:
			return listAllows(policy, "NSS ", policy.NSSGroups, "TLS group")
		case library == "libssh" && policy.LibsshSet:
			return listAllows(policy, "libssh ", policy.LibsshKeyExchange, "key exchange")
		}
	}
	return fallback
}

// gnuTLSByItsFile gives the answer of a GnuTLS that goes by its own settings file, nil if
// there is none.
func gnuTLSByItsFile(config *gnutlsreport.Config, part *subject.StackPart) {
	const asked = "has ML-KEM, but offers it only when a setting asks for it"
	switch {
	case config == nil:
		part.NotReadyBySettings(asked)
	case !config.Read:
		part.NotKnown(asked + ", and `" + config.Path + "` could not be read")
	default:
		if answer := gnutlsrules.File(config.Settings, config.SystemDefault); !answer.Offers {
			part.NotReadyBySettings("has ML-KEM, but `" + config.Path + "` " + answer.Why)
			return
		}
		part.Ready("supports ML-KEM, and `" + config.Path + "` asks for it")
	}
}

// noTLS13 is the answer of a crypto policy that switches TLS 1.3 off.
func noTLS13(policy *cryptopolicyreport.Policy) policyAnswer {
	return policyAnswer{why: "the crypto policy " + policy.Name + " does not allow TLS 1.3, which post-quantum key exchange needs"}
}

// listAllows judges one list of the policy's algorithms. library is whose
// list it is, with a space after it, or "" for the general one.
func listAllows(policy *cryptopolicyreport.Policy, library string, list []settingreport.Algorithm, what string) policyAnswer {
	names, restsOn := []string{}, []string{}
	for _, a := range list {
		if !catalogue.HasKEM(a.Primitives) {
			continue
		}
		names = append(names, a.Name)
		for _, primitive := range a.Primitives {
			if catalogue.IsKEM(primitive) && !slices.Contains(restsOn, primitive) {
				restsOn = append(restsOn, primitive)
			}
		}
	}
	allows := "the crypto policy " + policy.Name + " allows " + library
	if len(names) == 0 {
		return policyAnswer{why: allows + "no post-quantum " + what}
	}
	return policyAnswer{allowed: true, why: allows + strings.Join(names, ", "), restsOn: restsOn}
}

// followsPolicy says whether a library uses the crypto policy's
// settings: an OpenSSL whose openssl.cnf brings them in, or the
// distribution's own GnuTLS and NSS when there is a crypto policy.
func followsPolicy(report *hostreport.Report, library softwarereport.Library) bool {
	if report.CryptoPolicy == nil {
		return false
	}
	if library.Name == "OpenSSL" {
		for _, config := range report.OpenSSLConfigs {
			if config.UsesCryptoPolicy && slices.Contains(config.Libraries, library.Path) {
				return true
			}
		}
		return false
	}
	// Of the rest, the policy has settings for these two alone. Fedora's Botan
	// and Mbed TLS do not read it (Fedora 45, December 2026).
	return library.Package != nil && (library.Name == "GnuTLS" || library.Name == "NSS")
}

// The phrases the web page gives a "?" button to (output/help.go), and the
// words that must match there. In FIPS mode the FIPS provider, which can be
// older than OpenSSL, decides the answer; the crypto policy is said whether
// or not a copy follows it.
const (
	fipsProviderPhrase  = "FIPS mode: its FIPS provider"
	policyAllowsPhrase  = ", and the crypto policy allows it"
	policyIgnoredPhrase = ", and it does not follow the crypto policy"

	// For a GnuTLS that no policy speaks for, and whose own file is not known.
	gnuTLSUnasked = "has ML-KEM, but offers it only when a setting asks for it; this copy's settings are not read"

	// For a library in images whose own policies differ (containerpolicy.go).
	policiesDifferPhrase = ", but the crypto policy of some of the images that have it does not allow it"
)

// usesFIPSProvider says whether an OpenSSL does its cryptography in its
// FIPS provider in FIPS mode: Red Hat's does by itself, and any other
// when its openssl.cnf switches the fips provider on.
func usesFIPSProvider(report *hostreport.Report, openssl softwarereport.Library) bool {
	if openssl.FollowsFIPSMode {
		return true
	}
	for _, config := range report.OpenSSLConfigs {
		if slices.Contains(config.Libraries, openssl.Path) && slices.Contains(config.Providers, "fips") {
			return true
		}
	}
	return false
}

// fipsProviderAnswer judges an OpenSSL in FIPS mode by its FIPS
// provider's version: ML-KEM came with OpenSSL 3.5's FIPS provider.
func fipsProviderAnswer(report *hostreport.Report, openssl softwarereport.Library) (string, string) {
	for _, library := range report.Libraries {
		if library.Name != "OpenSSL FIPS provider" || openssl.ProviderFolder == "" || filepath.Dir(library.Path) != filepath.Clean(openssl.ProviderFolder) {
			continue
		}
		if !vercmp.Readable(library.UpstreamVersion) {
			return hostreport.ReadyUnknown, fipsProviderPhrase + "'s version is not known"
		}
		if vercmp.AtLeast(library.UpstreamVersion, 3, 5) {
			return hostreport.ReadyYes, fipsProviderPhrase + " " + library.UpstreamVersion + " supports ML-KEM"
		}
		return hostreport.ReadyNo, fipsProviderPhrase + " " + library.UpstreamVersion + " has no ML-KEM (added in 3.5)"
	}
	return hostreport.ReadyNo, fipsProviderPhrase + " was not found in its provider folder"
}

// compiledWithout is the reason for a copy whose version could have ML-KEM. That is
// settled when it is compiled: installing another library does not add it.
const compiledWithout = "this copy was compiled without ML-KEM support"

// noMLKEMWhy says why a library version has no ML-KEM.
func noMLKEMWhy(library softwarereport.Library) string {
	if (catalogue.Abilities{Primitives: library.Primitives}).BuiltWithout() {
		return compiledWithout
	}
	switch library.Name {
	case "Mbed TLS":
		return "this Mbed TLS has no ML-KEM or ML-DSA (no release has them yet)"
	case "Botan", "wolfSSL":
		return compiledWithout
	case "AWS-LC":
		return "no ML-KEM before AWS-LC 1.36"
	}
	return "no ML-KEM before " + library.Name + " " + catalogue.Since(library.Name, catalogue.MLKEM)
}
