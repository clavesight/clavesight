package hostscan

// This file works out the post-quantum readiness summary: can this
// machine's TLS stacks negotiate ML-KEM, and can its SSH offer a
// post-quantum key exchange? The answer is "yes" (every part can),
// "partly" (some can), "no" (none can: some certainly not, the rest not
// known) or "unknown" (nothing known either way).
//
// It is built from the report alone (Assess), never from the machine or
// from the policy's classifications, so a saved result gives the same
// answer anywhere, a later version's better rules reach old results, and a
// policy file cannot change it. Each part says why
// it can or cannot, taking into account what a version alone does not
// show:
//
//   - the crypto policy (Red Hat family): OpenSSL, GnuTLS, NSS and libssh
//     from the distribution use only the groups and key exchanges it
//     lists, so RHEL 9's DEFAULT (no ML-KEM group) stops all of them;
//   - FIPS mode: an OpenSSL that uses its FIPS provider in FIPS mode has
//     only the FIPS provider's algorithms, and the FIPS provider can be
//     older than OpenSSL itself (RHEL 9: 3.0.7, no ML-KEM);
//   - Java's own settings, already applied to its capabilities (java
//     package).
//
// Checked on AlmaLinux 10 in FIPS mode (December 2026): OpenSSL 3.5.9
// (FIPS provider 3.5.9), GnuTLS 3.8.10 and NSS 3.124 all negotiated
// SecP256r1MLKEM768, so FIPS mode alone does not stop GnuTLS or NSS.

import (
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/openssh"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/pqc"
	"github.com/clavesight/clavesight/internal/scan/host/java"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// bundledMark goes after the name of a library found by the disk search
// ("NSS 3.125.1 (bundled copy)"): a copy that came with other software,
// such as Firefox's own NSS, not the system's. It is part of the name, not
// of the reason, since it says which copy this is, whatever the answer.
const bundledMark = " (bundled copy)"

// builtInName names a TLS library built into a program's file: "BoringSSL
// in chrome", "OpenSSL 3.1.4 in code-tunnel". The file's name says which
// program it is, so what the program was built from is added only when it
// says something more: an Electron app's own name is not Electron, and
// Electron's version tells which Chromium it has ("BoringSSL in
// claude-desktop (Electron 45.6.1)"); a Node.js that is not called "node"
// is named as Node.js. A Chromium-based browser's name says it already.
func builtInName(library hostreport.Library) string {
	file := filepath.Base(library.Path)
	name := hostreport.VersionText(library.Name, library.UpstreamVersion) + " in " + file
	if electron, found := strings.CutPrefix(library.Description, libfiles.InsideElectron+" "); found {
		name += " (Electron " + electron + ")"
	}
	if library.Description == libfiles.InsideNode && file != "node" && file != "node.exe" {
		name += " (Node.js)"
	}
	return name
}

// rustlsProvider gives the part of a rustls copy's description that
// decides its answer, its cryptography provider, after the words given:
// ", through aws-lc-rs 1.17.1" or ", with ring 0.17.14". It is "" for
// anything that is not rustls.
func rustlsProvider(library hostreport.Library, words string) string {
	provider, found := strings.CutPrefix(library.Description, libfiles.InsideRust+", with ")
	if !found {
		return ""
	}
	return words + provider
}

// tlsLibraries are the TLS libraries counted. Libgcrypt, Nettle and liboqs
// are building blocks, not TLS stacks, and provider modules belong to
// their OpenSSL.
var tlsLibraries = map[string]bool{"OpenSSL": true, "LibreSSL": true, "GnuTLS": true, "NSS": true,
	"wolfSSL": true, "Mbed TLS": true, "Botan": true}

// judgedByFile are the libraries whose post-quantum answer comes from what
// the file holds, so they need no version for it.
var judgedByFile = map[string]bool{"Mbed TLS": true, "Botan": true, "wolfSSL": true}

// readinessPart is one part of the readiness answer while
// summariseReadiness works it out: the report's part, and the file whose
// use (seen by markUse, inuse.go) means the part is in use. The report
// keeps only the part.
type readinessPart struct {
	hostreport.PQPart
	usedFile   string // the file whose use means the part is used
	usedFolder bool   // usedFile is a folder: any file in it counts
}

// withoutFile makes readiness parts of parts with no file to watch.
func withoutFile(parts []hostreport.PQPart) []readinessPart {
	wrapped := make([]readinessPart, 0, len(parts))
	for _, part := range parts {
		wrapped = append(wrapped, readinessPart{PQPart: part})
	}
	return wrapped
}

// reportParts gives the report's parts of readiness parts.
func reportParts(parts []readinessPart) []hostreport.PQPart {
	plain := make([]hostreport.PQPart, 0, len(parts))
	for _, part := range parts {
		plain = append(plain, part.PQPart)
	}
	return plain
}

// AssessSaved works out the readiness of a report read from a results
// file, with this version's rules. A report saved by an earlier version
// has no facts to do it from and keeps the answer it was saved with.
func AssessSaved(report *hostreport.Report) {
	if report.ReadinessFacts != nil {
		report.PQReadiness = Assess(report)
	}
}

// Assess works out the readiness summary from a report.
func Assess(report *hostreport.Report) *hostreport.PQReadiness {
	r := &hostreport.PQReadiness{}
	// The parts are gathered with the files that tell whether they are
	// used, until applyUse has looked.
	var parts []readinessPart
	policyTLS, policyTLSWhy := policyAllows(report.CryptoPolicy, "TLS")
	policySSH, policySSHWhy := policyAllows(report.CryptoPolicy, "SSH")
	fipsOn := report.FIPSMode == sysconfig.FIPSOn

	for _, library := range report.Libraries {
		// The copy inside Python's cryptography package is for
		// cryptography in general: Python's own TLS uses the ssl module's
		// OpenSSL, so it is listed but not counted as a TLS stack.
		if !tlsLibraries[library.Name] || library.Description == libfiles.InsideCryptography || library.Description == libfiles.InsideNoTLS {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: hostreport.VersionText(library.Name, library.UpstreamVersion), Path: library.Path}, usedFile: library.Path}
		// Copies found by the disk search are bundled with other software:
		// they follow neither the crypto policy nor (as far as is known)
		// FIPS mode.
		inLibraryFolder := library.FoundBy == "library folder"
		switch {
		case library.UpstreamVersion == "" && !judgedByFile[library.Name]:
			part.PostQuantum, part.Why = hostreport.ReadyUnknown, "version not known"
		case !slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = hostreport.ReadyNo, noMLKEMWhy(library)
		case inLibraryFolder && followsPolicy(report, library) && !libraryPolicyAllows(report, library.Name, policyTLS, policyTLSWhy).allowed:
			part.PostQuantum, part.Why = hostreport.ReadyNo, libraryPolicyAllows(report, library.Name, policyTLS, policyTLSWhy).why
		case inLibraryFolder && library.Name == "OpenSSL" && fipsOn && usesFIPSProvider(report, library):
			part.PostQuantum, part.Why = fipsProviderAnswer(report, library)
		default:
			part.PostQuantum, part.Why = hostreport.ReadyYes, "has ML-KEM"
			if inLibraryFolder && followsPolicy(report, library) {
				part.Why += ", and the crypto policy allows it"
			}
		}
		switch {
		case library.Description == libfiles.InsideNode || library.Description == libfiles.InsideProgram:
			part.What = builtInName(library) // says where it is already
		case library.FoundBy == "disk search":
			part.What += bundledMark
		}
		parts = append(parts, part)
	}

	// SSH clients with their own cryptography (libfiles/sshclients.go).
	for _, library := range report.Libraries {
		if library.Description != libfiles.InsideSSHClient || openssh.JudgedByConfig(report, library.Path) {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "SSH", Path: library.Path, PostQuantum: hostreport.ReadyNo,
			What: hostreport.VersionText(library.Name, library.UpstreamVersion) + " client (" + filepath.Base(library.Path) + ")",
			Why:  "this client has no post-quantum key exchange"}, usedFile: library.Path}
		if len(library.Capabilities) > 0 {
			part.PostQuantum, part.Why = hostreport.ReadyYes, "has "+strings.Join(library.Capabilities, " and ")+" key exchange"
		}
		parts = append(parts, part)
	}

	// TLS compiled into programs (libfiles/builtin.go).
	for _, library := range report.Libraries {
		if library.Name != "rustls" && library.Name != "BoringSSL" {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", Path: library.Path, What: builtInName(library)}, usedFile: library.Path}
		switch {
		case slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = hostreport.ReadyYes, "has ML-KEM"+rustlsProvider(library, ", through ")
		case len(library.Primitives) > 0:
			part.PostQuantum, part.Why = hostreport.ReadyNo, "no ML-KEM"+rustlsProvider(library, ", with ")
		default:
			part.PostQuantum, part.Why = hostreport.ReadyUnknown, "cannot tell"+rustlsProvider(library, ": built ")
		}
		parts = append(parts, part)
	}

	for _, j := range report.Java {
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: hostreport.VersionText("Java", j.Version), Path: j.Path}, usedFile: j.Path, usedFolder: true}
		switch {
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEM):
			part.PostQuantum, part.Why = hostreport.ReadyYes, "TLS offers X25519MLKEM768"
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEMBackport):
			part.PostQuantum, part.Why = hostreport.ReadyUnknown, "X25519MLKEM768 backported into this Java; whether it is on by default is not known"
		case j.CapabilitiesNote != "":
			part.PostQuantum, part.Why = hostreport.ReadyNo, j.CapabilitiesNote
		default:
			part.PostQuantum, part.Why = hostreport.ReadyNo, "no X25519MLKEM768 before Java 27 (going by the version: the Java's files could not be searched)"
		}
		parts = append(parts, part)
	}

	// Bouncy Castle's TLS part, found inside Java archives (java/bctls.go).
	for _, l := range report.JavaLibraries {
		if !hostreport.IsBouncyCastleTLS(l) {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: strings.TrimSpace("Bouncy Castle TLS "+l.Version) + " (" + hostreport.JavaLibraryPart(l) + ")",
			Path: hostreport.JavaLibraryPath(l)}, usedFile: l.Archive}
		primitive := hostreport.BouncyCastleTLSPrimitive(l)
		switch primitive {
		case hostreport.PrimitiveBCTLSFirst:
			part.PostQuantum, part.Why = hostreport.ReadyYes, "offers X25519MLKEM768 first by default"
		case hostreport.PrimitiveBCTLSLater:
			part.PostQuantum, part.Why = hostreport.ReadyYes, "offers X25519MLKEM768 by default, after the classical groups"
		case hostreport.PrimitiveBCTLSWithout:
			part.PostQuantum, part.Why = hostreport.ReadyNo, "no X25519MLKEM768 in its TLS code (Bouncy Castle has it from 1.81)"
			if strings.Contains(hostreport.JavaLibraryPart(l), "fips") {
				part.Why = "the FIPS edition offers no ML-KEM group: bc-fips has no ML-KEM"
			}
		}
		parts = append(parts, part)
	}

	// .NET Framework programs that will not use TLS 1.3: one entry each.
	for _, d := range report.DotNetPrograms {
		parts = append(parts, readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: ".NET Framework program " + filepath.Base(d.Path),
			Path: d.Path, PostQuantum: hostreport.ReadyNo, Why: d.Why}, usedFile: d.Path})
	}
	for _, g := range report.GoPrograms {
		if !g.UsesTLS {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: "Go program " + filepath.Base(g.Path) + " (" + g.GoVersion + ")", Path: g.Path}, usedFile: g.Path}
		switch {
		case slices.Contains(g.Primitives, "Go-TLS-ML-KEM"):
			part.PostQuantum, part.Why = hostreport.ReadyYes, "offers X25519MLKEM768 by default"
		case slices.Contains(g.Primitives, "Kyber-draft"):
			part.PostQuantum, part.Why = hostreport.ReadyNo, "offers only the pre-standard Kyber draft"
		default:
			part.PostQuantum, part.Why = hostreport.ReadyNo, "offers no post-quantum key exchange by default"
		}
		parts = append(parts, part)
	}

	if report.SChannel != nil {
		part := readinessPart{PQPart: schannelPart(report.SChannel)}
		part.usedFile = report.SChannel.DLL
		parts = append(parts, part)
	}
	if report.DotNet != nil {
		parts = append(parts, withoutFile(dotNetParts(report.DotNet))...) // dotnet.go
	}
	parts = append(parts, withoutFile(winHTTPParts(report.WinHTTP))...) // dotnet.go

	// SSH: each OpenSSH server by its sshd_config (sshd.go), and libssh.
	if servers, ok := sshServerParts(report); ok {
		parts = append(parts, withoutFile(servers)...)
	} else {
		parts = append(parts, withoutFile(fallbackSSHParts(report))...)
	}
	for _, s := range list.Hosts() { // the subjects whose parts count with the stacks: the SSH client
		if stacked, ok := s.(subject.Stacked); ok && s.Present(report) {
			parts = append(parts, withoutFile(stacked.Stacks(report))...)
		}
	}
	for _, library := range report.Libraries {
		if library.Name != "libssh" {
			continue
		}
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "SSH", What: hostreport.VersionText("libssh", library.UpstreamVersion), Path: library.Path}, usedFile: library.Path}
		switch {
		case !slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = hostreport.ReadyNo, "libssh has post-quantum key exchange only from 0.12"
		case report.CryptoPolicy != nil && library.Package != nil && !libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).allowed:
			part.PostQuantum, part.Why = hostreport.ReadyNo, libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).why
		case report.CryptoPolicy != nil && report.CryptoPolicy.LibsshSet && library.Package != nil:
			part.PostQuantum, part.Why = hostreport.ReadyYes, libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).why
		default:
			part.PostQuantum, part.Why = hostreport.ReadyYes, "has mlkem768x25519-sha256 and sntrup761x25519-sha512"
		}
		parts = append(parts, part)
	}

	r.Parts = applyUse(report, parts) // inuse.go
	complete := report.Running != nil && report.Running.Complete
	r.TLS = overall(r.Parts, "TLS", complete)
	r.SSH = overall(r.Parts, "SSH", complete)
	for _, s := range list.Hosts() { // the subjects: disk encryption, VPN settings
		if s.Present(report) {
			r.Parts = append(r.Parts, s.Readiness(report)...)
			if protocol := s.ReadinessProtocol(); protocol != "" {
				r.SetAnswer(protocol, overall(r.Parts, protocol, false))
			}
		}
	}
	if len(report.Certificates) > 0 {
		r.Parts = append(r.Parts, certificateParts(report.Certificates)...)
		r.Certificates = overall(r.Parts, "Certificate", false)
	}
	for i := range r.Parts {
		part := &r.Parts[i]
		if is := containerOf(report.ContainerFolders, part.Path); is != "" {
			part.In = is // not for a certificate in a running container, which has its own
		}
	}
	if report.ReadinessFacts != nil {
		r.Images = imageAnswers(r.Parts, report.ReadinessFacts.Images)
	}
	return r
}

// containerOf says which container or image a path is in, "" for none: the
// innermost of the report's container folders that holds it.
func containerOf(folders []hostreport.ContainerFolder, path string) string {
	is, longest := "", 0
	for _, f := range folders {
		if len(f.Folder) > longest && strings.HasPrefix(path, f.Folder+"/") {
			is, longest = f.Is, len(f.Folder)
		}
	}
	return is
}

// imageAnswers judges each image on the parts a container made from it
// would see.
func imageAnswers(parts []hostreport.PQPart, images []hostreport.ContainerImage) []hostreport.ImageReadiness {
	result := []hostreport.ImageReadiness{}
	for _, image := range images {
		own := []hostreport.PQPart{}
		for _, folder := range image.Layers {
			for _, part := range parts {
				inside, found := strings.CutPrefix(part.Path, folder+"/")
				if !found || slices.Contains(image.Hidden, part.Path) {
					continue
				}
				part.Path, part.In = "/"+inside, ""
				// Within its image it is not "bundled": it may well be the
				// image's own system library.
				part.What = strings.TrimSuffix(part.What, bundledMark)
				own = append(own, part)
			}
		}
		// A container with no TLS or SSH files of its own says nothing.
		if len(own) == 0 && strings.HasSuffix(image.Name, "(its own files)") {
			continue
		}
		result = append(result, hostreport.ImageReadiness{Name: image.Name, Parts: own,
			TLS: overall(own, "TLS", false), SSH: overall(own, "SSH", false)})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// fallbackSSHParts judges the OpenSSH server when its sshd_config was not
// read: as the crypto policy configures it, or else by its package's
// version. The policy's OpenSSH settings exist whether or not sshd is
// installed, so they count only when the openssh-server package is (or
// when packages could not be listed).
func fallbackSSHParts(report *hostreport.Report) (parts []hostreport.PQPart) {
	switch {
	case report.CryptoPolicy != nil && len(report.CryptoPolicy.SSHServerKeyExchange) > 0 && (report.PackageManager == "" || hasPackage(report, "openssh-server")):
		part := hostreport.PQPart{Protocol: "SSH", What: "OpenSSH server (crypto policy " + report.CryptoPolicy.Name + ")"}
		allowed, why := policyAllows(report.CryptoPolicy, "SSH")
		why += " (sshd_config not read)"
		if allowed {
			part.PostQuantum, part.Why = hostreport.ReadyYes, why
		} else {
			part.PostQuantum, part.Why = hostreport.ReadyNo, why
		}
		parts = append(parts, part)
	default:
		for _, p := range report.Packages {
			if p.Name != "openssh-server" && p.Name != "openssh-portable" {
				continue
			}
			version := upstreamOf(p.Version)
			part := hostreport.PQPart{Protocol: "SSH", What: "OpenSSH server " + version + " (package " + p.Name + ")"}
			if libfiles.AtLeast(version, 9, 0, 0) {
				part.PostQuantum, part.Why = hostreport.ReadyYes, "post-quantum key exchange on by default from OpenSSH 9.0 (sshd_config not read)"
			} else {
				part.PostQuantum, part.Why = hostreport.ReadyNo, "post-quantum key exchange on by default only from OpenSSH 9.0"
			}
			parts = append(parts, part)
		}
	}
	return parts
}

// policyAllows says whether the crypto policy lets TLS (or the SSH
// server) use a post-quantum key exchange, and says why in words. No
// crypto policy allows everything.
func policyAllows(policy *hostreport.CryptoPolicy, protocol string) (bool, string) {
	if policy == nil {
		return true, ""
	}
	list := policy.TLSGroups
	if protocol == "SSH" {
		list = policy.SSHServerKeyExchange
	}
	names := postQuantumNames(list)
	if len(names) == 0 {
		return false, "the crypto policy " + policy.Name + " allows no post-quantum " + map[string]string{"TLS": "TLS group", "SSH": "SSH key exchange"}[protocol]
	}
	return true, "the crypto policy " + policy.Name + " allows " + strings.Join(names, ", ")
}

// policyAnswer is what the crypto policy says about one library.
type policyAnswer struct {
	allowed bool
	why     string
}

// libraryPolicyAllows says whether the crypto policy lets a library use a
// post-quantum key exchange. GnuTLS, NSS and libssh each have their own
// list in the policy, which is used when the policy has one (they need not
// match OpenSSL's: on AlmaLinux 10 libssh has mlkem768x25519-sha256 and
// the OpenSSH server does not). Without one, the answer for OpenSSL (TLS)
// or the OpenSSH server (libssh), given as fallback, stands in.
func libraryPolicyAllows(report *hostreport.Report, library string, fallback bool, fallbackWhy string) policyAnswer {
	policy := report.CryptoPolicy
	if policy != nil {
		switch {
		case library == "GnuTLS" && policy.GnuTLSSet:
			return listAllows(policy, "GnuTLS", policy.GnuTLSGroups, "TLS group")
		case library == "NSS" && policy.NSSSet:
			return listAllows(policy, "NSS", policy.NSSGroups, "TLS group")
		case library == "libssh" && policy.LibsshSet:
			return listAllows(policy, "libssh", policy.LibsshKeyExchange, "key exchange")
		}
	}
	return policyAnswer{fallback, fallbackWhy}
}

// listAllows judges one list of the policy's algorithms.
func listAllows(policy *hostreport.CryptoPolicy, library string, list []hostreport.Algorithm, what string) policyAnswer {
	names := postQuantumNames(list)
	if len(names) == 0 {
		return policyAnswer{false, "the crypto policy " + policy.Name + " allows " + library + " no post-quantum " + what}
	}
	return policyAnswer{true, "the crypto policy " + policy.Name + " allows " + library + " " + strings.Join(names, ", ")}
}

// postQuantumNames picks the post-quantum algorithms out of a list.
func postQuantumNames(list []hostreport.Algorithm) []string {
	names := []string{}
	for _, a := range list {
		if pqc.HasKEM(a.Primitives) {
			names = append(names, a.Name)
		}
	}
	return names
}

// followsPolicy says whether a library uses the crypto policy's
// settings: an OpenSSL whose openssl.cnf brings them in, or the
// distribution's own GnuTLS and NSS when there is a crypto policy.
func followsPolicy(report *hostreport.Report, library hostreport.Library) bool {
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
	return library.Package != nil
}

// usesFIPSProvider says whether an OpenSSL does its cryptography in its
// FIPS provider in FIPS mode: Red Hat's does by itself, and any other
// when its openssl.cnf switches the fips provider on.
func usesFIPSProvider(report *hostreport.Report, openssl hostreport.Library) bool {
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
func fipsProviderAnswer(report *hostreport.Report, openssl hostreport.Library) (string, string) {
	for _, library := range report.Libraries {
		if library.Name != "OpenSSL FIPS provider" || openssl.ProviderFolder == "" || filepath.Dir(library.Path) != filepath.Clean(openssl.ProviderFolder) {
			continue
		}
		if libfiles.AtLeast(library.UpstreamVersion, 3, 5, 0) {
			return hostreport.ReadyYes, "in FIPS mode it uses its FIPS provider " + library.UpstreamVersion + ", which has ML-KEM"
		}
		return hostreport.ReadyNo, "in FIPS mode it uses its FIPS provider " + library.UpstreamVersion + ", which has no ML-KEM (added in 3.5)"
	}
	return hostreport.ReadyNo, "in FIPS mode it uses a FIPS provider, and none was found in its provider folder"
}

// noMLKEMWhy says why a library version has no ML-KEM.
func noMLKEMWhy(library hostreport.Library) string {
	if slices.Contains(library.Primitives, "GnuTLS-without-ML-KEM") {
		return "built without ML-KEM (no leancrypto or liboqs)"
	}
	switch library.Name {
	case "Mbed TLS":
		return "this Mbed TLS has no ML-KEM or ML-DSA (no release has them yet)"
	case "Botan":
		return "built without ML-KEM"
	case "wolfSSL":
		return "built without ML-KEM (a build option)"
	}
	since := map[string]string{"OpenSSL": "3.5", "GnuTLS": "3.8.8", "NSS": "3.105", "LibreSSL": "4.3"}[library.Name]
	return "no ML-KEM before " + library.Name + " " + since
}

// schannelPart judges Windows' SChannel by its TLS groups.
func schannelPart(s *hostreport.SChannel) hostreport.PQPart {
	part := hostreport.PQPart{Protocol: "TLS", What: "Windows SChannel (build " + strconv.Itoa(s.WindowsBuild) + ")",
		PostQuantum: hostreport.ReadyNo, Why: "SChannel's group list has no ML-KEM group"}
	for _, g := range s.Groups {
		mlkem := false
		for _, primitive := range g.Primitives {
			mlkem = mlkem || strings.HasPrefix(primitive, "ML-KEM-")
		}
		if !mlkem {
			continue
		}
		if g.Status == sysconfig.StatusEnabled {
			part.PostQuantum, part.Why = hostreport.ReadyYes, g.Name+" is switched on"
			return part
		}
		part.Why = "the ML-KEM groups are not switched on (" + g.Name + ": " + g.Status + ")"
	}
	return part
}

// overall turns the parts of one protocol into the machine's answer.
//
// If every running program was seen (complete) and some part of this
// protocol is in use, parts not seen in use do not count: an old library
// left on the disk, that nothing runs and no program needs, does not spoil
// the answer of a machine whose software is ready. A library that programs
// on the disk need ("linked") counts, as they can be started at any time.
// Otherwise every part counts.
func overall(parts []hostreport.PQPart, protocol string, complete bool) string {
	someInUse := slices.ContainsFunc(parts, func(p hostreport.PQPart) bool {
		return p.Protocol == protocol && (p.Use == hostreport.UseListening || p.Use == hostreport.UseRunning || p.Use == hostreport.UseLinked)
	})
	yes, no, unknown := 0, 0, 0
	for _, part := range parts {
		if part.Protocol != protocol || (complete && someInUse && part.Use == hostreport.UseNotSeen) {
			continue
		}
		switch part.PostQuantum {
		case hostreport.ReadyYes:
			yes++
		case hostreport.ReadyNo:
			no++
		default:
			unknown++
		}
	}
	switch {
	case yes+no+unknown == 0:
		return hostreport.ReadyNone
	case yes > 0 && no == 0 && unknown == 0:
		return hostreport.ReadyYes
	case yes > 0:
		return hostreport.ReadyPartly
	case no > 0:
		return hostreport.ReadyNo // none ready, and some certainly not
	}
	return hostreport.ReadyUnknown
}

// upstreamOf takes a package version such as Debian's "1:10.0p1-7" or
// Red Hat's "9.9p1-7.el10" down to its leading numbers, "10.0" or "9.9".
func upstreamOf(version string) string {
	if _, after, found := strings.Cut(version, ":"); found {
		version = after
	}
	end := 0
	for end < len(version) && (version[end] == '.' || (version[end] >= '0' && version[end] <= '9')) {
		end++
	}
	return strings.TrimSuffix(version[:end], ".")
}

// hasPackage says whether a package of that name is installed.
func hasPackage(report *hostreport.Report, name string) bool {
	for _, p := range report.Packages {
		if p.Name == name {
			return true
		}
	}
	return false
}
