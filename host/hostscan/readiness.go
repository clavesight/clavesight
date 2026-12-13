package hostscan

// This file works out the post-quantum readiness summary: can this
// machine's TLS stacks negotiate ML-KEM, and can its SSH offer a
// post-quantum key exchange? The answer is "yes" (every part can),
// "partly" (some can), "no" (none can: some certainly not, the rest not
// known) or "unknown" (nothing known either way).
//
// It is built from facts already in the report, never from the policy's
// classifications, so a policy file cannot change it. Each part says why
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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/host/libfiles"
	"github.com/clavesight/clavesight/host/running"
	"github.com/clavesight/clavesight/host/sysconfig"
)

// The answers, for the whole machine and for each part.
const (
	ReadyYes     = "yes"
	ReadyPartly  = "partly"
	ReadyNo      = "no"
	ReadyUnknown = "unknown"
	ReadyNone    = "none" // nothing of that kind was found
)

// AnswerWord is how an answer reads in every readable report (the host
// report and the readiness report made with -from): "ready", "partly",
// "not ready", "unknown" (the user's choice, 2026-12-12). The JSON report
// keeps the short values above, which programs reading it rely on.
func AnswerWord(answer string) string {
	switch answer {
	case ReadyYes:
		return "ready"
	case ReadyNo:
		return "not ready"
	case ReadyNone:
		return "none found"
	}
	return answer // partly, unknown
}

// PQReadiness is the summary. TLS and SSH are answered separately: a
// machine can be ready for one and not the other.
type PQReadiness struct {
	// Images judges each container image on its own (containers.go).
	Images []ImageReadiness `json:"images,omitempty"`

	TLS string `json:"tls"`
	SSH string `json:"ssh"`

	// DataAtRest answers for encrypted volumes (diskcrypt.go): "yes" means
	// no volume can be unlocked using public-key cryptography. "" where
	// not looked for.
	DataAtRest string `json:"data_at_rest,omitempty"`

	// VPN answers for the machine's VPN settings (vpn.go): "yes" means
	// every IPsec connection requires ML-KEM and every WireGuard tunnel
	// has a pre-shared key on every peer. It counts towards "harvest now,
	// decrypt later" with TLS and SSH, as it is the same question. ""
	// where no VPN settings were found.
	VPN string `json:"vpn,omitempty"`

	// Certificates answers for the machine's own certificates
	// (certificates.go): "yes" means every certificate's key, signature
	// and chain is post-quantum. It is separate from TLS and SSH, and
	// "" where certificates are not looked for.
	Certificates string   `json:"certificates,omitempty"`
	Parts        []PQPart `json:"parts"`
}

// PQPart is one TLS or SSH stack and whether it can use post-quantum key
// exchange.
type PQPart struct {
	Protocol    string `json:"protocol"` // "TLS", "SSH", "VPN", "Disk" or "Certificate"
	What        string `json:"what"`     // for example "OpenSSL 3.5.9"
	Path        string `json:"path,omitempty"`
	PostQuantum string `json:"post_quantum"` // ReadyYes, ReadyNo or ReadyUnknown
	Why         string `json:"why"`

	// Use says whether it was in use during the scan (UseListening,
	// UseRunning, UseLinked, UseNotSeen, or "" if that cannot be told),
	// and UsedBy by which programs (inuse.go).
	Use    string `json:"use,omitempty"`
	UsedBy string `json:"used_by,omitempty"`

	// In is the container or image the file is in, if any.
	In string `json:"in,omitempty"`

	usedFile   string // the file whose use means the part is used
	usedFolder bool   // usedFile is a folder: any file in it counts
}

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
func builtInName(library Library) string {
	file := filepath.Base(library.Path)
	name := versionText(library.Name, library.UpstreamVersion) + " in " + file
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
func rustlsProvider(library Library, words string) string {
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

// summariseReadiness fills in report.PQReadiness. libraries is what
// libfiles found in the library folders, for the facts the report does
// not keep (each OpenSSL's provider folder and whether it follows FIPS
// mode). It runs after the packages are known.
//
// processes is what is running (nil if not known).
func summariseReadiness(report *Report, libraries []libfiles.Found, processes *running.Result) {
	byPath := map[string]libfiles.Found{}
	for _, f := range libraries {
		byPath[f.Path] = f
	}
	markServiceUse(report, processes) // certificates.go
	r := &PQReadiness{Parts: []PQPart{}}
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
		part := PQPart{Protocol: "TLS", What: versionText(library.Name, library.UpstreamVersion), Path: library.Path, usedFile: library.Path}
		found, known := byPath[library.Path]
		// Copies found by the disk search are bundled with other software:
		// they follow neither the crypto policy nor (as far as is known)
		// FIPS mode.
		inLibraryFolder := library.FoundBy == "library folder"
		switch {
		case library.UpstreamVersion == "" && !judgedByFile[library.Name]:
			part.PostQuantum, part.Why = ReadyUnknown, "version not known"
		case !slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = ReadyNo, noMLKEMWhy(library)
		case inLibraryFolder && followsPolicy(report, library) && !libraryPolicyAllows(report, library.Name, policyTLS, policyTLSWhy).allowed:
			part.PostQuantum, part.Why = ReadyNo, libraryPolicyAllows(report, library.Name, policyTLS, policyTLSWhy).why
		case known && library.Name == "OpenSSL" && fipsOn && usesFIPSProvider(report, found):
			part.PostQuantum, part.Why = fipsProviderAnswer(report, found)
		default:
			part.PostQuantum, part.Why = ReadyYes, "has ML-KEM"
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
		r.Parts = append(r.Parts, part)
	}

	// SSH clients with their own cryptography (libfiles/sshclients.go).
	for _, library := range report.Libraries {
		if library.Description != libfiles.InsideSSHClient || judgedByConfig(report, library.Path) {
			continue
		}
		part := PQPart{Protocol: "SSH", Path: library.Path, usedFile: library.Path, PostQuantum: ReadyNo,
			What: versionText(library.Name, library.UpstreamVersion) + " client (" + filepath.Base(library.Path) + ")",
			Why:  "this client has no post-quantum key exchange"}
		if len(library.Capabilities) > 0 {
			part.PostQuantum, part.Why = ReadyYes, "has "+strings.Join(library.Capabilities, " and ")+" key exchange"
		}
		r.Parts = append(r.Parts, part)
	}

	// TLS compiled into programs (libfiles/builtin.go).
	for _, library := range report.Libraries {
		if library.Name != "rustls" && library.Name != "BoringSSL" {
			continue
		}
		part := PQPart{Protocol: "TLS", Path: library.Path, usedFile: library.Path, What: builtInName(library)}
		switch {
		case slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = ReadyYes, "has ML-KEM"+rustlsProvider(library, ", through ")
		case len(library.Primitives) > 0:
			part.PostQuantum, part.Why = ReadyNo, "no ML-KEM"+rustlsProvider(library, ", with ")
		default:
			part.PostQuantum, part.Why = ReadyUnknown, "cannot tell"+rustlsProvider(library, ": built ")
		}
		r.Parts = append(r.Parts, part)
	}

	for _, j := range report.Java {
		part := PQPart{Protocol: "TLS", What: versionText("Java", j.Version), Path: j.Path, usedFile: j.Path, usedFolder: true}
		switch {
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEM):
			part.PostQuantum, part.Why = ReadyYes, "TLS offers X25519MLKEM768"
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEMBackport):
			part.PostQuantum, part.Why = ReadyUnknown, "X25519MLKEM768 backported into this Java; whether it is on by default is not known"
		case j.CapabilitiesNote != "":
			part.PostQuantum, part.Why = ReadyNo, j.CapabilitiesNote
		default:
			part.PostQuantum, part.Why = ReadyNo, "no X25519MLKEM768 before Java 27 (going by the version: the Java's files could not be searched)"
		}
		r.Parts = append(r.Parts, part)
	}

	// Bouncy Castle's TLS part, found inside Java archives (java/bctls.go).
	for _, l := range report.JavaLibraries {
		if !IsBouncyCastleTLS(l) {
			continue
		}
		part := PQPart{Protocol: "TLS", What: strings.TrimSpace("Bouncy Castle TLS "+l.Version) + " (" + JavaLibraryPart(l) + ")",
			Path: JavaLibraryPath(l), usedFile: l.Archive}
		primitive := BouncyCastleTLSPrimitive(l)
		switch primitive {
		case java.PrimitiveBCTLSFirst:
			part.PostQuantum, part.Why = ReadyYes, "offers X25519MLKEM768 first by default"
		case java.PrimitiveBCTLSLater:
			part.PostQuantum, part.Why = ReadyYes, "offers X25519MLKEM768 by default, but after the classical groups: used only when the server prefers it"
		case java.PrimitiveBCTLSWithout:
			part.PostQuantum, part.Why = ReadyNo, "no X25519MLKEM768 in its TLS code (Bouncy Castle has it from 1.81)"
			if strings.Contains(JavaLibraryPart(l), "fips") {
				part.Why = "the FIPS edition offers no ML-KEM group: bc-fips has no ML-KEM"
			}
		}
		r.Parts = append(r.Parts, part)
	}

	// .NET Framework programs that will not use TLS 1.3: one entry each.
	for _, d := range report.DotNetPrograms {
		r.Parts = append(r.Parts, PQPart{Protocol: "TLS", What: ".NET Framework program " + filepath.Base(d.Path),
			Path: d.Path, PostQuantum: ReadyNo, Why: d.Why, usedFile: d.Path})
	}
	for _, g := range report.GoPrograms {
		if !g.UsesTLS {
			continue
		}
		part := PQPart{Protocol: "TLS", What: "Go program " + filepath.Base(g.Path) + " (" + g.GoVersion + ")", Path: g.Path, usedFile: g.Path}
		switch {
		case slices.Contains(g.Primitives, "Go-TLS-ML-KEM"):
			part.PostQuantum, part.Why = ReadyYes, "offers X25519MLKEM768 by default"
		case slices.Contains(g.Primitives, "Kyber-draft"):
			part.PostQuantum, part.Why = ReadyNo, "offers only the pre-standard Kyber draft"
		default:
			part.PostQuantum, part.Why = ReadyNo, "offers no post-quantum key exchange by default"
		}
		r.Parts = append(r.Parts, part)
	}

	if report.SChannel != nil {
		part := schannelPart(report.SChannel)
		// Programs use SChannel by loading its DLL.
		if root := os.Getenv("SystemRoot"); root != "" {
			part.usedFile = filepath.Join(root, "System32", "schannel.dll")
		}
		r.Parts = append(r.Parts, part)
	}
	if report.DotNet != nil {
		r.Parts = append(r.Parts, dotNetParts(report.DotNet)...) // dotnet.go
	}
	r.Parts = append(r.Parts, winHTTPParts(report.WinHTTP)...) // dotnet.go

	// SSH: each OpenSSH server by its sshd_config (sshd.go), and libssh.
	if servers, ok := sshServerParts(report); ok {
		r.Parts = append(r.Parts, servers...)
	} else {
		fallbackSSHPart(report, r)
	}
	r.Parts = append(r.Parts, sshClientParts(report)...) // sshclient.go
	for _, library := range report.Libraries {
		if library.Name != "libssh" {
			continue
		}
		part := PQPart{Protocol: "SSH", What: versionText("libssh", library.UpstreamVersion), Path: library.Path, usedFile: library.Path}
		switch {
		case !slices.Contains(library.Capabilities, "ML-KEM"):
			part.PostQuantum, part.Why = ReadyNo, "libssh has post-quantum key exchange only from 0.12"
		case report.CryptoPolicy != nil && library.Package != nil && !libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).allowed:
			part.PostQuantum, part.Why = ReadyNo, libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).why
		case report.CryptoPolicy != nil && report.CryptoPolicy.LibsshSet && library.Package != nil:
			part.PostQuantum, part.Why = ReadyYes, libraryPolicyAllows(report, "libssh", policySSH, policySSHWhy).why
		default:
			part.PostQuantum, part.Why = ReadyYes, "has mlkem768x25519-sha256 and sntrup761x25519-sha512"
		}
		r.Parts = append(r.Parts, part)
	}

	complete := false
	if processes != nil {
		r.Parts = markUse(report, r.Parts, *processes) // inuse.go
		complete = report.Running.Complete
	}
	r.TLS = overall(r.Parts, "TLS", complete)
	r.SSH = overall(r.Parts, "SSH", complete)
	if report.DiskEncryption != nil {
		r.Parts = append(r.Parts, diskParts(report.DiskEncryption)...)
		r.DataAtRest = overall(r.Parts, "Disk", false)
	}
	if report.VPN != nil {
		r.Parts = append(r.Parts, vpnParts(report.VPN)...)
		r.VPN = overall(r.Parts, "VPN", false)
	}
	if len(report.Certificates) > 0 {
		r.Parts = append(r.Parts, certificateParts(report.Certificates)...)
		r.Certificates = overall(r.Parts, "Certificate", false)
	}
	report.PQReadiness = r
}

// fallbackSSHPart judges the OpenSSH server when its sshd_config was not
// read: as the crypto policy configures it, or else by its package's
// version. The policy's OpenSSH settings exist whether or not sshd is
// installed, so they count only when the openssh-server package is (or
// when packages could not be listed).
func fallbackSSHPart(report *Report, r *PQReadiness) {
	switch {
	case report.CryptoPolicy != nil && len(report.CryptoPolicy.SSHServerKeyExchange) > 0 && (report.PackageManager == "" || hasPackage(report, "openssh-server")):
		part := PQPart{Protocol: "SSH", What: "OpenSSH server (crypto policy " + report.CryptoPolicy.Name + ")"}
		allowed, why := policyAllows(report.CryptoPolicy, "SSH")
		why += " (sshd_config not read)"
		if allowed {
			part.PostQuantum, part.Why = ReadyYes, why
		} else {
			part.PostQuantum, part.Why = ReadyNo, why
		}
		r.Parts = append(r.Parts, part)
	default:
		for _, p := range report.Packages {
			if p.Name != "openssh-server" && p.Name != "openssh-portable" {
				continue
			}
			version := upstreamOf(p.Version)
			part := PQPart{Protocol: "SSH", What: "OpenSSH server " + version + " (package " + p.Name + ")"}
			if libfiles.AtLeast(version, 9, 0, 0) {
				part.PostQuantum, part.Why = ReadyYes, "post-quantum key exchange on by default from OpenSSH 9.0 (sshd_config not read)"
			} else {
				part.PostQuantum, part.Why = ReadyNo, "post-quantum key exchange on by default only from OpenSSH 9.0"
			}
			r.Parts = append(r.Parts, part)
		}
	}
}

// policyAllows says whether the crypto policy lets TLS (or the SSH
// server) use a post-quantum key exchange, and says why in words. No
// crypto policy allows everything.
func policyAllows(policy *CryptoPolicy, protocol string) (bool, string) {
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
func libraryPolicyAllows(report *Report, library string, fallback bool, fallbackWhy string) policyAnswer {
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
func listAllows(policy *CryptoPolicy, library string, list []Algorithm, what string) policyAnswer {
	names := postQuantumNames(list)
	if len(names) == 0 {
		return policyAnswer{false, "the crypto policy " + policy.Name + " allows " + library + " no post-quantum " + what}
	}
	return policyAnswer{true, "the crypto policy " + policy.Name + " allows " + library + " " + strings.Join(names, ", ")}
}

// postQuantumNames picks the post-quantum algorithms out of a list.
func postQuantumNames(list []Algorithm) []string {
	names := []string{}
	for _, a := range list {
		for _, primitive := range a.Primitives {
			if strings.HasPrefix(primitive, "ML-KEM-") || primitive == "sntrup761" {
				names = append(names, a.Name)
				break
			}
		}
	}
	return names
}

// followsPolicy says whether a library uses the crypto policy's
// settings: an OpenSSL whose openssl.cnf brings them in, or the
// distribution's own GnuTLS and NSS when there is a crypto policy.
func followsPolicy(report *Report, library Library) bool {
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
func usesFIPSProvider(report *Report, found libfiles.Found) bool {
	if found.FollowsFIPSMode {
		return true
	}
	for _, config := range report.OpenSSLConfigs {
		if slices.Contains(config.Libraries, found.Path) && slices.Contains(config.Providers, "fips") {
			return true
		}
	}
	return false
}

// fipsProviderAnswer judges an OpenSSL in FIPS mode by its FIPS
// provider's version: ML-KEM came with OpenSSL 3.5's FIPS provider.
func fipsProviderAnswer(report *Report, found libfiles.Found) (string, string) {
	for _, library := range report.Libraries {
		if library.Name != "OpenSSL FIPS provider" || found.ModulesDir == "" || filepath.Dir(library.Path) != filepath.Clean(found.ModulesDir) {
			continue
		}
		if libfiles.AtLeast(library.UpstreamVersion, 3, 5, 0) {
			return ReadyYes, "in FIPS mode it uses its FIPS provider " + library.UpstreamVersion + ", which has ML-KEM"
		}
		return ReadyNo, "in FIPS mode it uses its FIPS provider " + library.UpstreamVersion + ", which has no ML-KEM (added in 3.5)"
	}
	return ReadyNo, "in FIPS mode it uses a FIPS provider, and none was found in its provider folder"
}

// noMLKEMWhy says why a library version has no ML-KEM.
func noMLKEMWhy(library Library) string {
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
func schannelPart(s *SChannel) PQPart {
	part := PQPart{Protocol: "TLS", What: "Windows SChannel (build " + strconv.Itoa(s.WindowsBuild) + ")",
		PostQuantum: ReadyNo, Why: "SChannel's group list has no ML-KEM group"}
	for _, g := range s.Groups {
		mlkem := false
		for _, primitive := range g.Primitives {
			mlkem = mlkem || strings.HasPrefix(primitive, "ML-KEM-")
		}
		if !mlkem {
			continue
		}
		if g.Status == sysconfig.StatusEnabled {
			part.PostQuantum, part.Why = ReadyYes, g.Name+" is switched on"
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
func overall(parts []PQPart, protocol string, complete bool) string {
	someInUse := slices.ContainsFunc(parts, func(p PQPart) bool {
		return p.Protocol == protocol && (p.Use == UseListening || p.Use == UseRunning || p.Use == UseLinked)
	})
	yes, no, unknown := 0, 0, 0
	for _, part := range parts {
		if part.Protocol != protocol || (complete && someInUse && part.Use == UseNotSeen) {
			continue
		}
		switch part.PostQuantum {
		case ReadyYes:
			yes++
		case ReadyNo:
			no++
		default:
			unknown++
		}
	}
	switch {
	case yes+no+unknown == 0:
		return ReadyNone
	case yes > 0 && no == 0 && unknown == 0:
		return ReadyYes
	case yes > 0:
		return ReadyPartly
	case no > 0:
		return ReadyNo // none ready, and some certainly not
	}
	return ReadyUnknown
}

// versionText is "OpenSSL 3.5.9", or the name alone without a version.
func versionText(name, version string) string {
	if version == "" {
		return name
	}
	return name + " " + version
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
func hasPackage(report *Report, name string) bool {
	for _, p := range report.Packages {
		if p.Name == name {
			return true
		}
	}
	return false
}
