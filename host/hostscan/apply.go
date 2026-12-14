package hostscan

// This file classifies what the host scan found, using the security
// policy, and fills in the report's non-compliant and not-covered lists.
//
// It lives here rather than in the policy package (where the network
// scans are classified) because the policy package cannot import this
// one: this package already imports the policy package for its Options.
// It uses the policy's public Classify, with the same protocol names as
// the network scans for the crypto policy's algorithms ("tls", "ssh"), so
// they are classified exactly alike.

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/host/sysconfig"
	"github.com/clavesight/clavesight/policy"
)

// findings collects the summary lists. Everything found about one item
// (a Java installation, a Go program, the crypto policy, SChannel) becomes
// one line, so a machine with many old programs gets one line per program,
// not one per setting:
//
//	Java 17.0.19 (/usr/lib/jvm/java-17) (Java-9-to-23: no ML-KEM ...): allows
//	Diffie-Hellman groups under 2048 bits (FFDH-1024: ...); allows SHA-1 ...
type findings struct {
	nonCompliant itemList
	notCovered   itemList
	quantum      bool // a verdict gave policy.QuantumReason
}

// itemList is one summary list, kept in the order the items were first
// met.
type itemList struct {
	items []*findingItem
	at    map[string]*findingItem
}

// findingItem is everything one item needs attention for: its own
// verdict's reason, if it has one, and each problem with its reason.
type findingItem struct {
	name     string
	reason   string // the item's own verdict (for example its version)
	problems []findingProblem
}

type findingProblem struct{ what, reason string }

// note records the verdict on an item as a whole (a library, a key), if
// it needs attention.
func (f *findings) note(item string, verdict policy.Verdict) {
	f.noteAbout(item, "", verdict)
}

// noteAbout records a verdict on one thing about an item (a setting it
// allows), if it needs attention. An empty problem means the item itself.
func (f *findings) noteAbout(item, problem string, verdict policy.Verdict) {
	if strings.Contains(verdict.Reason, policy.QuantumReason) {
		f.quantum = true
	}
	switch verdict.Classification {
	case policy.NonCompliant:
		f.nonCompliant.add(item, problem, verdict.Reason)
	case policy.Unclassified:
		f.notCovered.add(item, problem, verdict.Reason)
	}
}

// add puts a problem under its item, starting the item if it is new.
func (list *itemList) add(item, problem, reason string) {
	if list.at == nil {
		list.at = map[string]*findingItem{}
	}
	entry := list.at[item]
	if entry == nil {
		entry = &findingItem{name: item}
		list.at[item] = entry
		list.items = append(list.items, entry)
	}
	if problem == "" {
		entry.reason = reason
		return
	}
	entry.problems = append(entry.problems, findingProblem{problem, reason})
}

// lines writes each item as one line: the item, its own reason in brackets,
// then its problems after a colon, separated by semicolons. When every
// problem starts with the same word ("allows"), it is written once.
func (list *itemList) lines() []string {
	out := []string{}
	for _, entry := range list.items {
		line := entry.name
		if entry.reason != "" {
			line += " (" + entry.reason + ")"
		}
		if len(entry.problems) > 0 {
			verb := commonFirstWord(entry.problems)
			// Problems that fail only because they are classical public-key
			// cryptography share one reason, so they are named together at
			// the end, as in the server reports' summary.
			parts, quantum := []string{}, []string{}
			for _, problem := range entry.problems {
				part := strings.TrimPrefix(problem.what, verb)
				if quantumOnly(problem.reason) {
					quantum = append(quantum, part)
					continue
				}
				if problem.reason != "" {
					part += " (" + problem.reason + ")"
				}
				parts = append(parts, part)
			}
			if len(quantum) > 0 {
				parts = append(parts, strings.Join(quantum, ", ")+" ("+policy.QuantumReason+")")
			}
			line += ": " + verb + strings.Join(parts, "; ")
		}
		out = append(out, line)
	}
	return out
}

// quantumOnly says whether a reason is only "quantum-vulnerable", for one
// or more primitives ("ECDSA, P-256: quantum-vulnerable").
func quantumOnly(reason string) bool {
	if reason == "" {
		return false
	}
	for _, part := range strings.Split(reason, "; ") {
		if !strings.HasSuffix(part, ": "+policy.QuantumReason) {
			return false
		}
	}
	return true
}

// commonFirstWord is the first word and its space ("allows ") when every
// problem starts with it, and more than one problem does; otherwise "".
func commonFirstWord(problems []findingProblem) string {
	if len(problems) < 2 {
		return ""
	}
	first, _, found := strings.Cut(problems[0].what, " ")
	if !found {
		return ""
	}
	for _, problem := range problems[1:] {
		if !strings.HasPrefix(problem.what, first+" ") {
			return ""
		}
	}
	return first + " "
}

// The names of the items in the findings that are libraries and programs,
// which the host report shows in its CRYPTOGRAPHY FOUND table instead of
// among the findings (output/hostfound.go). Both use these, so they agree.

// LibraryItem names a library in the findings.
func LibraryItem(l Library) string {
	return "Library: " + strings.TrimSpace(l.Name+" "+l.UpstreamVersion) + " (" + l.Path + ")"
}

// JavaItem names a Java installation in the findings.
func JavaItem(j Java) string {
	return strings.TrimSpace("Java "+j.Version) + " (" + j.Path + ")"
}

// OpenSSHServerItem names an OpenSSH server in the findings, by its
// sshd_config.
func OpenSSHServerItem(s SSHServer) string {
	return VersionText("OpenSSH server", s.Version) + " (" + s.Path + ")"
}

// OpenSSHClientItem names an OpenSSH client in the findings, by its
// ssh_config.
func OpenSSHClientItem(c SSHClient) string {
	return VersionText("OpenSSH client", c.Version) + " (" + c.Path + ")"
}

// opensshPrimitive gives the policy rule name for the OpenSSH server or
// client whose settings are at path, from its readiness answer: pq when it
// uses a post-quantum key exchange, noPQ when it does not, "" when that is
// not known (then it is not classified).
func opensshPrimitive(report *Report, path, pq, noPQ string) string {
	if report.PQReadiness == nil {
		return ""
	}
	for _, part := range report.PQReadiness.Parts {
		if part.Protocol != "SSH" || part.Path != path {
			continue
		}
		switch part.PostQuantum {
		case ReadyYes:
			return pq
		case ReadyNo:
			return noPQ
		}
	}
	return ""
}

// JavaLibraryPart gives an archive library's part as people call it:
// "org.bouncycastle:bcprov-jdk18on" (from pom.properties) and
// "bcprov-jdk15on" become "bcprov"; "bcprov" stays as it is.
func JavaLibraryPart(l JavaLibrary) string {
	part := l.Artifact
	if at := strings.LastIndex(part, ":"); at >= 0 {
		part = part[at+1:]
	}
	if at := strings.Index(part, "-jdk"); at > 0 {
		part = part[:at]
	}
	return part
}

// JavaLibraryPath gives where a library inside a Java archive is: the
// archive on disk, then "!" and the path within it, if it is inside
// another archive ("/opt/shop.war!WEB-INF/lib/bctls.jar").
func JavaLibraryPath(l JavaLibrary) string {
	if l.Inside != "" {
		return l.Archive + "!" + l.Inside
	}
	return l.Archive
}

// JavaLibraryItem names a library inside a Java archive in the findings.
func JavaLibraryItem(l JavaLibrary) string {
	return strings.TrimSpace(l.Name+" "+l.Version) + " (" + JavaLibraryPart(l) + ", " + JavaLibraryPath(l) + ")"
}

// IsBouncyCastleTLS says whether a library inside a Java archive is
// Bouncy Castle's TLS part (bctls, bctls-fips, or a bundle or shaded copy
// that holds its TLS code): a TLS stack, counted in the TLS answer.
func IsBouncyCastleTLS(l JavaLibrary) bool {
	return l.Name == "Bouncy Castle" && slices.Contains(l.Capabilities, java.CapabilityBCTLS)
}

// bouncyCastleTLSPrimitive gives Bouncy Castle's TLS part its policy
// primitive, from what its class files hold (java/bctls.go).
func bouncyCastleTLSPrimitive(l JavaLibrary) string {
	switch {
	case slices.Contains(l.Capabilities, java.CapabilityBCTLSHybridFirst):
		return java.PrimitiveBCTLSFirst
	case slices.Contains(l.Capabilities, java.CapabilityBCTLSHybridLater):
		return java.PrimitiveBCTLSLater
	}
	return java.PrimitiveBCTLSWithout
}

// GoItem names a Go program in the findings.
func GoItem(g GoProgram) string {
	return "Go program " + g.Path + " (" + g.GoVersion + ")"
}

// DotNetItem names a .NET Framework program in the findings.
func DotNetItem(d DotNetProgram) string {
	return ".NET Framework program " + d.Path + " (" + d.Why + ")"
}

// classify applies the policy to the whole report, one subject at a time. The
// order of the calls is the order of the findings in the report.
func classify(report *Report, p *policy.Policy) {
	f := &findings{}

	classifyLibraries(report, p, f)
	classifyDiskEncryption(report, p, f)
	classifyJava(report, p, f)
	classifyDotNetPrograms(report, p, f)
	classifyGoPrograms(report, p, f)
	classifyCryptoPolicy(report, p, f)
	classifySSHServers(report, p, f)
	classifyJavaLibraries(report, p, f)
	classifyOpenSSH(report, p, f)
	classifySSHClients(report, p, f)
	classifyVPN(report, p, f)
	classifySSHHostCertificates(report, p, f)
	classifySSHTrustedKeys(report, p, f)
	classifySChannelSettings(report, p, f)
	classifyTrustStores(report, p, f)
	classifyCertificates(report, p, f)
	classifyFiles(report, p, f)

	report.NonCompliant = append(report.NonCompliant, f.nonCompliant.lines()...)
	if f.quantum && !slices.Contains(report.Notes, policy.QuantumNote) {
		report.Notes = append(report.Notes, policy.QuantumNote)
	}
	report.NotCoveredByPolicy = append(report.NotCoveredByPolicy, f.notCovered.lines()...)
}

// classifyLibraries classifies the cryptography libraries.
func classifyLibraries(report *Report, p *policy.Policy, f *findings) {
	// Libraries. Only those with primitives are classified: for the
	// others (GnuTLS, NSS and so on) the built-in policy has no version
	// rules yet, and saying "unclassified" for each would only be noise.
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if len(library.Primitives) == 0 {
			continue
		}
		verdict := p.Classify(policy.ProtocolHost, library.Name, library.Primitives)
		library.Classification, library.Reason = verdict.Classification, verdict.Reason
		f.note(LibraryItem(*library), verdict)
	}
}

// classifyDiskEncryption classifies encrypted volumes and how they are
// unlocked.
func classifyDiskEncryption(report *Report, p *policy.Policy, f *findings) {
	// Encrypted volumes: the data cipher, and the public-key algorithm of
	// an unlock method (a curve, or RSA).
	if report.DiskEncryption != nil {
		for i := range report.DiskEncryption.Volumes {
			v := &report.DiskEncryption.Volumes[i]
			if len(v.Primitives) > 0 {
				verdict := p.Classify(policy.ProtocolHost, v.Algorithm, v.Primitives)
				v.Classification, v.Reason = verdict.Classification, verdict.Reason
				f.note("Disk encryption: "+v.Algorithm+" ("+v.Device+")", verdict)
			}
			for k := range v.Unlock {
				method := &v.Unlock[k]
				if len(method.Primitives) == 0 {
					continue
				}
				verdict := p.ClassifyAs(policy.ProtocolHost, policy.UseKeyExchange, method.Type, method.Primitives)
				method.Classification, method.Reason = verdict.Classification, verdict.Reason
				f.note("Disk unlock: "+method.Type+" ("+v.Device+")", verdict)
			}
		}
	}
}

// classifyJava classifies each Java installation.
func classifyJava(report *Report, p *policy.Policy, f *findings) {
	// Java: the version, and every weakness its settings do not fully
	// refuse.
	for i := range report.Java {
		j := &report.Java[i]
		where := JavaItem(*j)
		if len(j.Primitives) > 0 {
			verdict := p.Classify(policy.ProtocolHost, "Java", j.Primitives)
			j.Classification, j.Reason = verdict.Classification, verdict.Reason
			f.note(where, verdict)
		}
		for k := range j.Checks {
			check := &j.Checks[k]
			if check.Status == "disabled" {
				continue
			}
			verdict := p.Classify(policy.ProtocolHost, check.Name, check.Primitives)
			check.Classification, check.Reason = verdict.Classification, verdict.Reason
			what := "allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.noteAbout(where, what, verdict)
		}
	}
}

// classifyDotNetPrograms classifies .NET Framework programs.
func classifyDotNetPrograms(report *Report, p *policy.Policy, f *findings) {
	// .NET Framework programs that stay below TLS 1.3.
	for i := range report.DotNetPrograms {
		d := &report.DotNetPrograms[i]
		verdict := p.Classify(policy.ProtocolHost, ".NET", d.Primitives)
		d.Classification, d.Reason = verdict.Classification, verdict.Reason
		f.note(DotNetItem(*d), verdict)
	}
}

// classifyGoPrograms classifies Go programs.
func classifyGoPrograms(report *Report, p *policy.Policy, f *findings) {
	// Go programs found by the disk search: what their TLS offers by
	// default, and each older behaviour they still allow.
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		where := GoItem(*g)
		if len(g.Primitives) > 0 {
			verdict := p.Classify(policy.ProtocolHost, "Go", g.Primitives)
			g.Classification, g.Reason = verdict.Classification, verdict.Reason
			f.note(where, verdict)
		}
		for k := range g.Checks {
			check := &g.Checks[k]
			if check.Status != "allowed" {
				continue
			}
			verdict := p.Classify(policy.ProtocolHost, check.Name, check.Primitives)
			check.Classification, check.Reason = verdict.Classification, verdict.Reason
			f.noteAbout(where, "allows "+check.Name+" ("+check.Setting+")", verdict)
		}
	}
}

// classifyCryptoPolicy classifies what the crypto policy allows.
func classifyCryptoPolicy(report *Report, p *policy.Policy, f *findings) {
	// The crypto policy's algorithms, as the network scan classifies
	// them.
	if c := report.CryptoPolicy; c != nil {
		lists := []struct {
			protocol   string
			use        string // see policy.ClassifyAs
			what       string
			algorithms []Algorithm
		}{
			{policy.ProtocolTLS, "", "allows TLS version", c.TLSVersions},
			{policy.ProtocolTLS, policy.UseKeyExchange, "allows TLS group", c.TLSGroups},
			{policy.ProtocolTLS, policy.UseEndEntity, "allows TLS signature scheme", c.TLSSignatureSchemes},
			{policy.ProtocolSSH, policy.UseKeyExchange, "allows SSH server key exchange", c.SSHServerKeyExchange},
			{policy.ProtocolSSH, policy.UseEndEntity, "allows SSH server host key algorithm", c.SSHServerHostKeys},
			{policy.ProtocolTLS, policy.UseKeyExchange, "allows GnuTLS group", c.GnuTLSGroups},
			{policy.ProtocolTLS, policy.UseKeyExchange, "allows NSS group", c.NSSGroups},
			{policy.ProtocolSSH, policy.UseKeyExchange, "allows libssh key exchange", c.LibsshKeyExchange},
			{policy.ProtocolSSH, policy.UseKeyExchange, "allows SSH client key exchange", c.SSHClientKeyExchange},
		}
		for _, list := range lists {
			for i := range list.algorithms {
				algorithm := &list.algorithms[i]
				verdict := p.ClassifyAs(list.protocol, list.use, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.noteAbout("Crypto policy "+c.Name, list.what+" "+algorithm.Name, verdict)
			}
		}
	}
}

// classifySSHServers classifies what each sshd_config allows, and the
// server's host keys.
func classifySSHServers(report *Report, p *policy.Policy, f *findings) {
	// What sshd_config itself allows.
	for _, server := range report.SSHServers {
		for i := range server.KeyExchange {
			algorithm := &server.KeyExchange[i]
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.note(server.KexSetIn+" allows SSH server key exchange: "+algorithm.Name, verdict)
		}
		for i := range server.HostKeyAlgorithms {
			algorithm := &server.HostKeyAlgorithms[i]
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.note(server.HostKeyAlgorithmsSetIn+" allows SSH server host key algorithm: "+algorithm.Name, verdict)
		}
		classifySSHSymmetric(p, f, server.CiphersSetIn, "SSH server", server.Ciphers, server.MACsSetIn, server.MACs)
		for i := range server.HostKeys {
			key := &server.HostKeys[i]
			if key.Type == "" {
				continue
			}
			name := key.Kind
			if key.Bits > 0 {
				name += " " + strconv.Itoa(key.Bits)
			}
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, name, key.Algorithm.Primitives)
			key.Algorithm.Classification, key.Algorithm.Reason = verdict.Classification, verdict.Reason
			f.note("SSH server host key "+key.Path+": "+name, verdict)
		}
	}
}

// classifyJavaLibraries classifies the libraries found in Java archives.
func classifyJavaLibraries(report *Report, p *policy.Policy, f *findings) {
	// Bouncy Castle's algorithms part, judged on having ML-KEM's classes,
	// and its TLS part, judged on what its TLS offers by default. The
	// other parts (bcpkix, bcmail, ...) hold no algorithms of their own,
	// and the other libraries found in archives have no rules yet.
	for i := range report.JavaLibraries {
		l := &report.JavaLibraries[i]
		var primitive string
		switch part := JavaLibraryPart(*l); {
		case IsBouncyCastleTLS(*l):
			primitive = bouncyCastleTLSPrimitive(*l)
		case l.Name != "Bouncy Castle" || (part != "bcprov" && part != "bc-fips"):
			continue
		case slices.Contains(l.Capabilities, "ML-KEM"):
			primitive = java.PrimitiveBouncyCastlePQ
		default:
			primitive = java.PrimitiveBouncyCastleNoPQ
		}
		verdict := p.Classify(policy.ProtocolHost, l.Name, []string{primitive})
		l.Classification, l.Reason = verdict.Classification, verdict.Reason
		f.note(JavaLibraryItem(*l), verdict)
	}
}

// classifyOpenSSH classifies the OpenSSH servers and clients themselves.
func classifyOpenSSH(report *Report, p *policy.Policy, f *findings) {
	// OpenSSH itself, judged on the key exchanges it really uses: its
	// built-in list, or what its settings make of it. Without this, an
	// sshd_config that sets nothing would leave sshd unjudged.
	for i := range report.SSHServers {
		server := &report.SSHServers[i]
		if primitive := opensshPrimitive(report, server.Path, sysconfig.PrimitiveSSHServerPQ, sysconfig.PrimitiveSSHServerNoPQ); primitive != "" {
			verdict := p.Classify(policy.ProtocolHost, "OpenSSH server", []string{primitive})
			server.Classification, server.Reason = verdict.Classification, verdict.Reason
			f.note(OpenSSHServerItem(*server), verdict)
		}
	}
	for i := range report.SSHClients {
		client := &report.SSHClients[i]
		if primitive := opensshPrimitive(report, client.Path, sysconfig.PrimitiveSSHClientPQ, sysconfig.PrimitiveSSHClientNoPQ); primitive != "" {
			verdict := p.Classify(policy.ProtocolHost, "OpenSSH client", []string{primitive})
			client.Classification, client.Reason = verdict.Classification, verdict.Reason
			f.note(OpenSSHClientItem(*client), verdict)
		}
	}
}

// classifySSHClients classifies what each ssh_config allows.
func classifySSHClients(report *Report, p *policy.Policy, f *findings) {
	// What ssh_config itself allows.
	for _, client := range report.SSHClients {
		for i := range client.KeyExchange {
			algorithm := &client.KeyExchange[i]
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.note(client.KexSetIn+" allows SSH client key exchange: "+algorithm.Name, verdict)
		}
		classifySSHSymmetric(p, f, client.CiphersSetIn, "SSH client", client.Ciphers, client.MACsSetIn, client.MACs)
	}
}

// classifyVPN classifies what the VPN settings allow.
func classifyVPN(report *Report, p *policy.Policy, f *findings) {
	// What the VPN settings allow (vpn.go): IPsec key exchanges by the IKE
	// rules, and WireGuard's X25519.
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			for i := range c.KeyExchange {
				algorithm := &c.KeyExchange[i]
				verdict := p.ClassifyAs(policy.ProtocolIKE, policy.UseKeyExchange, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.note(c.ProposalsSetIn+" allows "+c.Software+" key exchange: "+algorithm.Name, verdict)
			}
		}
		for _, t := range report.VPN.WireGuard {
			for i := range t.KeyExchange {
				algorithm := &t.KeyExchange[i]
				verdict := p.ClassifyAs(policy.ProtocolIKE, policy.UseKeyExchange, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.note(t.File+" uses WireGuard key exchange: "+algorithm.Name, verdict)
			}
		}
	}
}

// classifySSHHostCertificates classifies SSH host certificates.
func classifySSHHostCertificates(report *Report, p *policy.Policy, f *findings) {
	// Host certificates: the host key inside is an end-entity key, and the
	// certificate authority's key that signed it is trusted directly by
	// clients, so it is classified as a root.
	for _, server := range report.SSHServers {
		for i := range server.HostCertificates {
			cert := &server.HostCertificates[i]
			if cert.Note != "" {
				continue
			}
			key := certinfo.KeyText(cert.KeyKind, cert.Bits, cert.Curve)
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, key, cert.Key.Primitives)
			cert.Key.Classification, cert.Key.Reason = verdict.Classification, verdict.Reason
			f.note("SSH host certificate "+cert.Path+" key: "+key, verdict)

			authority := certinfo.KeyText(cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve)
			verdict = p.ClassifyAs(policy.ProtocolSSH, policy.UseCertificateAuthorityRoot, authority, cert.Authority.Primitives)
			cert.Authority.Classification, cert.Authority.Reason = verdict.Classification, verdict.Reason
			f.note("SSH host certificate "+cert.Path+" authority key: "+authority, verdict)
		}
	}
}

// classifySSHTrustedKeys classifies the keys sshd and ssh trust: certificate
// authorities and authorized keys.
func classifySSHTrustedKeys(report *Report, p *policy.Policy, f *findings) {
	// Authority keys sshd and ssh trust to sign certificates: clients and
	// users are let in on their strength, so they are roots.
	for _, server := range report.SSHServers {
		for i := range server.UserCAKeys {
			classifySSHAuthority(&server.UserCAKeys[i], p, f, "SSH user certificate authority key in")
		}
		if server.AuthorizedKeys != nil {
			classifyAuthorizedKeys(server.AuthorizedKeys, p, f)
		}
	}
	for _, client := range report.SSHClients {
		for i := range client.HostAuthorities {
			classifySSHAuthority(&client.HostAuthorities[i], p, f, "SSH host certificate authority key in")
		}
	}
}

// classifySSHAuthority classifies one certificate authority key. what says
// what trusts it, for the finding.
func classifySSHAuthority(key *SSHAuthorityKey, p *policy.Policy, f *findings, what string) {
	if key.Note != "" {
		return
	}
	name := certinfo.KeyText(key.Kind, key.Bits, key.Curve)
	verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseCertificateAuthorityRoot, name, key.Algorithm.Primitives)
	key.Algorithm.Classification, key.Algorithm.Reason = verdict.Classification, verdict.Reason
	f.note(what+" "+key.File+": "+name, verdict)
}

// classifySChannelSettings classifies what Windows' SChannel allows.
func classifySChannelSettings(report *Report, p *policy.Policy, f *findings) {
	// SChannel: every protocol version, suite, group and signature scheme
	// that can be used, as the network scan classifies them, and the
	// smallest keys accepted where suites using them are on.
	if s := report.SChannel; s != nil {
		for i := range s.Protocols {
			version := &s.Protocols[i]
			classifySChannel(f, p, "", version, "allows "+version.Name+" ("+version.Side+")")
		}
		lists := []struct {
			use     string // see policy.ClassifyAs
			what    string
			entries []SChannelEntry
		}{
			{"", "allows cipher suite ", s.CipherSuites},
			{policy.UseKeyExchange, "allows group ", s.Groups},
			{policy.UseEndEntity, "allows signature scheme ", s.SignatureSchemes},
		}
		for _, list := range lists {
			for i := range list.entries {
				classifySChannel(f, p, list.use, &list.entries[i], list.what+list.entries[i].Name)
			}
		}
		for i := range s.KeySizes {
			k := &s.KeySizes[i]
			if len(k.Primitives) == 0 {
				continue
			}
			verdict := p.Classify(policy.ProtocolTLS, k.Name, k.Primitives)
			k.Classification, k.Reason = verdict.Classification, verdict.Reason
			f.noteAbout("SChannel", "accepts keys down to "+strconv.Itoa(k.Bits)+" bits for "+k.Name+" ("+k.Setting+")", verdict)
		}
	}
}

// classifySChannel classifies one SChannel entry that can be used:
// enabled, or used when an application asks for it (which the finding
// says). Disabled and unsupported entries are not classified.
func classifySChannel(f *findings, p *policy.Policy, use string, e *SChannelEntry, what string) {
	if e.Status != sysconfig.StatusEnabled && e.Status != sysconfig.StatusOnRequest {
		return
	}
	verdict := p.ClassifyAs(policy.ProtocolTLS, use, e.Name, e.Primitives)
	e.Classification, e.Reason = verdict.Classification, verdict.Reason
	if e.Status == sysconfig.StatusOnRequest {
		what += " (" + e.Status + ")"
	} else if strings.HasPrefix(e.Setting, "Windows default") {
		what += " (" + e.Setting + ")"
	}
	f.noteAbout("SChannel", what, verdict)
}

// classifyTrustStores classifies the key of every trusted root with the
// policy's rules for roots, as a root in a server's chain is classified.
// (A root's own signature is never classified: nothing relies on it.)
// The same root is often in several stores; it gets one finding, naming
// them all.
func classifyTrustStores(report *Report, p *policy.Policy, f *findings) {
	order := []string{}
	stores := map[string][]string{}
	verdicts := map[string]policy.Verdict{}
	names := map[string]string{}
	for i := range report.TrustStores {
		store := &report.TrustStores[i]
		for k := range store.Roots {
			root := &store.Roots[k]
			key := &root.PublicKey
			// Named as the network scan names a root's key.
			verdict := p.ClassifyAs(policy.ProtocolTLS, policy.UseCertificateAuthorityRoot,
				keyText(*key)+" in root CA certificate "+rootName(*root),
				certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			fingerprint := root.SHA256Fingerprint
			if _, seen := verdicts[fingerprint]; !seen {
				order = append(order, fingerprint)
				verdicts[fingerprint] = verdict
				names[fingerprint] = rootName(*root) + " (" + keyText(*key) + " key)"
			}
			stores[fingerprint] = append(stores[fingerprint], store.Path)
		}
	}
	for _, fingerprint := range order {
		f.note("Trusted root CA "+names[fingerprint]+" in "+strings.Join(stores[fingerprint], ", "), verdicts[fingerprint])
	}
}

// keyText names a key as the network scan does: "RSA 2048 bits",
// "ECDSA P-256", "Ed25519".
func keyText(key certinfo.PublicKeyReport) string {
	return certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)
}

// classifyCertificates classifies the key and signature of each of the
// machine's own certificates that has not expired, and of the issuers
// above it, as the network scan does for a server's chain: the
// certificate itself as an end-entity, the others by their role. A
// self-signed certificate's signature is not classified. A root's key is
// already a finding under its trust store, so only the other issuers get
// findings of their own; the fields of every link are filled in.
func classifyCertificates(report *Report, p *policy.Policy, f *findings) {
	for i := range report.Certificates {
		c := &report.Certificates[i]
		if c.Expired {
			continue
		}
		where := "certificate " + c.Subject + " (" + c.Store + ")"

		key := &c.PublicKey
		verdict := p.ClassifyAs(policy.ProtocolTLS, policy.UseEndEntity, keyText(*key)+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.note("Machine "+where+": key "+keyText(*key), verdict)

		if !c.SelfSigned {
			verdict = p.ClassifyAs(policy.ProtocolTLS, policy.UseEndEntity, certinfo.SignatureText(c.SignatureAlgorithm, c.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
			c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
			f.note("Machine "+where+": signature "+certinfo.SignatureText(c.SignatureAlgorithm, c.IssuerKey), verdict)
		}

		for j := range c.Chain {
			link := &c.Chain[j]
			use, role := policy.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if link.Root {
				use, role = policy.UseCertificateAuthorityRoot, "root CA certificate "
			}
			role += link.Subject
			key := &link.PublicKey
			verdict := p.ClassifyAs(policy.ProtocolTLS, use, keyText(*key)+" in "+role,
				certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			if !link.Root {
				f.note("Machine "+where+": "+role+" key "+keyText(*key), verdict)
				sig := p.ClassifyAs(policy.ProtocolTLS, use, certinfo.SignatureName(link.SignatureAlgorithm)+" on "+role,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				link.SignatureClass, link.SignatureReason = sig.Classification, sig.Reason
				f.note("Machine "+where+": "+role+" signature "+certinfo.SignatureName(link.SignatureAlgorithm), sig)
			}
		}
	}
}

// classifyFiles classifies the certificates and private keys found in
// files (diskcerts.go). A certificate's key is judged by its role (a
// self-signed CA is a root, another CA an intermediate, the rest
// end-entities), and its signature too unless it is self-signed. Expired
// certificates are listed and not judged, as the machine's are.
func classifyFiles(report *Report, p *policy.Policy, f *findings) {
	for _, list := range [][]CertificateFile{report.CertificateFiles, report.StoreCertificates} {
		for i := range list {
			classifyCertificateFile(&list[i], p, f)
		}
	}
	for i := range report.KeyFiles {
		classifyKeyFile(&report.KeyFiles[i], p, f)
	}
	for i := range report.SigningKeys {
		classifySigningKey(&report.SigningKeys[i], p, f)
	}
	if report.SecureBoot != nil {
		for i := range report.SecureBoot.Keys {
			classifySecureBootKey(&report.SecureBoot.Keys[i], p, f)
		}
	}
	if report.KernelKeys != nil {
		classifyKernelKeys(report.KernelKeys, p, f)
	}
}

// classifyKernelKeys classifies the kernel's trusted keys as
// "software-signing" keys, and the hash its modules are signed with. An
// RSA key whose size is not known (the kernel does not show it) is
// judged as RSA only.
func classifyKernelKeys(k *KernelKeysReport, p *policy.Policy, f *findings) {
	if k.Hash != "" {
		verdict := p.Classify(policy.ProtocolTLS, k.Hash, []string{k.Hash})
		k.HashClassification, k.HashReason = verdict.Classification, verdict.Reason
		f.noteAbout("Kernel module signatures", "hash "+k.Hash, verdict)
	}
	for i := range k.Keys {
		key := &k.Keys[i]
		primitives := certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve)
		if key.Algorithm == "RSA" && key.Bits == 0 {
			primitives = []string{"RSA"}
		}
		text := certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)
		verdict := p.ClassifyAs(policy.ProtocolTLS, policy.UseSoftwareSigning, text+" in "+kernelKeyItem(*key), primitives)
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.noteAbout(kernelKeyItem(*key), "key "+text, verdict)
	}
}

// kernelKeyItem names a kernel key in the findings ("Kernel key in
// .builtin_trusted_keys (AlmaLinux kernel signing key)").
func kernelKeyItem(k KernelKey) string {
	return "Kernel key in " + k.Keyring + " (" + k.Name + ")"
}

// classifySigningKey classifies a package-signing key as a
// "software-signing" key. Expired and revoked keys sign nothing the
// machine accepts and are not classified.
func classifySigningKey(k *SigningKey, p *policy.Policy, f *findings) {
	if k.Algorithm == "" || k.Expired || k.Revoked {
		return
	}
	text := certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)
	verdict := p.ClassifyAs(policy.ProtocolTLS, policy.UseSoftwareSigning, text+" "+signingKeyItem(*k),
		certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve))
	k.Classification, k.Reason = verdict.Classification, verdict.Reason
	f.noteAbout(signingKeyItem(*k), "key "+text, verdict)
}

// classifySecureBootKey classifies a Secure Boot key, past its end date
// or not: firmware does not check dates. Only the key is classified: the
// certificate is trusted because it is in the variable, not because of
// its signature, as for a root.
func classifySecureBootKey(k *SecureBootKey, p *policy.Policy, f *findings) {
	if k.PublicKey == nil {
		return
	}
	text := keyText(*k.PublicKey)
	verdict := p.ClassifyAs(policy.ProtocolTLS, policy.UseSoftwareSigning, text+" in "+secureBootKeyItem(*k),
		certinfo.KeyPrimitives(k.PublicKey.Algorithm, k.PublicKey.Bits, k.PublicKey.Curve))
	k.PublicKey.Classification, k.PublicKey.Reason = verdict.Classification, verdict.Reason
	f.noteAbout(secureBootKeyItem(*k), "key "+text, verdict)
}

// signingKeyItem names a package-signing key in the findings ("Package
// signing key (apt) 6ED0E7B82643E131 (Debian Archive Automatic Signing
// Key...)").
func signingKeyItem(k SigningKey) string {
	id := k.Fingerprint
	if len(id) > 16 {
		id = id[len(id)-16:]
	}
	if id == "" && len(k.TrustedBy) > 0 {
		id = k.TrustedBy[0].File
	}
	item := "Package signing key (" + k.Manager + ") " + id
	if k.Name != "" {
		item += " (" + k.Name + ")"
	}
	return item
}

// secureBootKeyItem names a Secure Boot key in the findings ("Secure
// Boot db key (Microsoft Windows Production PCA 2011)").
func secureBootKeyItem(k SecureBootKey) string {
	name := shortName(k.Subject)
	if name == "" {
		name = k.Kind + " key " + k.SHA256Fingerprint[:min(16, len(k.SHA256Fingerprint))]
	}
	return "Secure Boot " + k.Variable + " key (" + name + ")"
}

// classifyCertificateFile classifies one certificate found in a file or a
// Windows store (see classifyFiles).
func classifyCertificateFile(c *CertificateFile, p *policy.Policy, f *findings) {
	if c.PublicKey == nil || c.Expired {
		return
	}
	use, role := policy.UseEndEntity, "certificate "
	switch {
	case c.CA && c.SelfSigned:
		use, role = policy.UseCertificateAuthorityRoot, "root CA certificate "
	case c.CA:
		use, role = policy.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
	}
	item := certificateFileItem(*c)
	key := c.PublicKey
	verdict := p.ClassifyAs(policy.ProtocolTLS, use, keyText(*key)+" in "+role+c.Subject,
		certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
	key.Classification, key.Reason = verdict.Classification, verdict.Reason
	f.noteAbout(item, "key "+keyText(*key), verdict)
	if !c.SelfSigned {
		verdict = p.ClassifyAs(policy.ProtocolTLS, use, certinfo.SignatureName(c.SignatureAlgorithm)+" on "+role+c.Subject,
			certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
		c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
		f.noteAbout(item, "signature "+certinfo.SignatureName(c.SignatureAlgorithm), verdict)
	}
}

// classifyKeyFile classifies one private key file.
func classifyKeyFile(k *KeyFile, p *policy.Policy, f *findings) {
	if k.Algorithm == "" || strings.HasPrefix(k.Algorithm, "not known") {
		return // encrypted PKCS #8: the kind of key is not known
	}
	protocol := policy.ProtocolTLS
	if k.SSHType != "" {
		protocol = policy.ProtocolSSH
	}
	text := certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)
	verdict := p.ClassifyAs(protocol, policy.UseEndEntity, text+" in key file "+k.Path,
		certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve))
	k.Classification, k.Reason = verdict.Classification, verdict.Reason
	f.noteAbout(keyFileItem(*k), "key "+text, verdict)
}

// certificateFileItem names a certificate found in a file in the findings
// ("Certificate file /etc/app/server.crt (www.example.com)"); the host
// report shows these in their own section (output/host.go).
func certificateFileItem(c CertificateFile) string {
	if c.Store != "" {
		return "Certificate in Windows store " + c.Store + " (" + shortName(c.Subject) + ")"
	}
	return "Certificate file " + c.Path + " (" + shortName(c.Subject) + ")"
}

// keyFileItem names a private key file in the findings.
func keyFileItem(k KeyFile) string {
	return "Private key file " + k.Path
}

// Reclassify classifies a host report again with a policy; see
// scanner.Reclassify.
func Reclassify(report *Report, p *policy.Policy) {
	classify(report, p)
}

// classifySSHSymmetric classifies the ciphers and MACs an SSH server's or
// client's settings allow, as the network scan does (see
// policy.applySSHSymmetric). who is "SSH server" or "SSH client".
func classifySSHSymmetric(p *policy.Policy, f *findings, ciphersSetIn, who string, ciphers []Algorithm, macsSetIn string, macs []Algorithm) {
	for _, list := range []struct {
		setIn, what string
		algorithms  []Algorithm
	}{
		{ciphersSetIn, "cipher", ciphers},
		{macsSetIn, "MAC", macs},
	} {
		for i := range list.algorithms {
			algorithm := &list.algorithms[i]
			verdict := p.ClassifyAs(policy.ProtocolSSH, "", algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.note(list.setIn+" allows "+who+" "+list.what+": "+algorithm.Name, verdict)
		}
	}
}

// sortAuthorizedKeys sorts every key a fresh scan read (authorizedkeys.go)
// into each SSH server's report: a key the policy rejects for a reason
// other than being quantum-vulnerable is "poor" and listed by user; a
// certificate authority is listed; the others are only counted by kind.
// classifyAuthorizedKeys then classifies what is listed. A report read back
// from a file has no keys left to sort, so only its lists are classified
// again.
func sortAuthorizedKeys(keysOf map[*AuthorizedKeys][]authorizedKey, p *policy.Policy) {
	for a, keys := range keysOf {
		ordinary := []authorizedKey{}
		poor := map[string]int{} // user, file and kind: place in a.Poor
		a.Poor, a.Authorities = nil, nil
		for _, k := range keys {
			text := certinfo.KeyText(k.algorithm, k.bits, k.curve)
			if k.authority {
				a.Authorities = append(a.Authorities, AuthorizedAuthority{User: k.user, File: k.file, Line: k.line,
					Key: text, Algorithm: k.algorithm, Bits: k.bits, Curve: k.curve})
				continue
			}
			ordinary = append(ordinary, k)
			if !isPoorKey(judgeLoginKey(p, k.algorithm, k.bits, k.curve)) {
				continue
			}
			id := k.user + "\x00" + k.file + "\x00" + text
			i, seen := poor[id]
			if !seen {
				i = len(a.Poor)
				poor[id] = i
				a.Poor = append(a.Poor, PoorAuthorizedKeys{User: k.user, File: k.file, Key: text,
					Algorithm: k.algorithm, Bits: k.bits, Curve: k.curve})
			}
			a.Poor[i].Lines = append(a.Poor[i].Lines, k.line)
		}
		a.Kinds = kindsOf(ordinary, certinfo.KeyText)
	}
}

// judgeLoginKey is the policy's verdict on a key that can log in.
func judgeLoginKey(p *policy.Policy, algorithm string, bits int, curve string) policy.Verdict {
	return p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, certinfo.KeyText(algorithm, bits, curve),
		certinfo.KeyPrimitives(algorithm, bits, curve))
}

// classifyAuthorizedKeys classifies the lists sortAuthorizedKeys made of
// the keys that can log in.
func classifyAuthorizedKeys(a *AuthorizedKeys, p *policy.Policy, f *findings) {
	judge := func(use, algorithm string, bits int, curve string) policy.Verdict {
		return p.ClassifyAs(policy.ProtocolSSH, use, certinfo.KeyText(algorithm, bits, curve),
			certinfo.KeyPrimitives(algorithm, bits, curve))
	}
	for i := range a.Kinds {
		kind := &a.Kinds[i]
		verdict := judge(policy.UseEndEntity, kind.Algorithm, kind.Bits, kind.Curve)
		kind.Classification, kind.Reason = verdict.Classification, verdict.Reason
	}
	for i := range a.Poor {
		k := &a.Poor[i]
		verdict := judge(policy.UseEndEntity, k.Algorithm, k.Bits, k.Curve)
		k.Classification, k.Reason = verdict.Classification, verdict.Reason
		f.noteAbout("SSH authorized keys of "+k.User+" in "+k.File, "key "+k.Key, verdict)
	}
	for i := range a.Authorities {
		k := &a.Authorities[i]
		verdict := judge(policy.UseCertificateAuthorityRoot, k.Algorithm, k.Bits, k.Curve)
		k.Classification, k.Reason = verdict.Classification, verdict.Reason
		f.noteAbout("SSH authorized keys of "+k.User+" in "+k.File, "certificate authority key "+k.Key, verdict)
	}
}

// isPoorKey says whether a key's verdict rejects it for a reason other
// than being quantum-vulnerable: a reason of the policy's own ("RSA key
// too small", "deprecated"), or a kind of key the policy does not know.
// The reasons of the primitives are joined as "RSA: quantum-vulnerable;
// RSA-1024: RSA key too small".
func isPoorKey(verdict policy.Verdict) bool {
	switch verdict.Classification {
	case policy.Unclassified:
		return true
	case policy.NonCompliant:
	default:
		return false
	}
	for _, part := range strings.Split(verdict.Reason, "; ") {
		if _, text, found := strings.Cut(part, ": "); found {
			part = text
		}
		if part != policy.QuantumReason {
			return true
		}
	}
	return false
}
