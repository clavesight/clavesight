package policy

// This file judges a host report: what the host scan found on one machine.
// It uses the same protocol names as the network reports for the crypto
// policy's algorithms ("tls", "ssh"), so they are judged exactly alike.

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/report/hostreport"
	"github.com/clavesight/clavesight/report/judgement"
)

// hostFindings collects the summary lists. Everything found about one item
// (a Java installation, a Go program, the crypto policy, SChannel) becomes
// one line, so a machine with many old programs gets one line per program,
// not one per setting:
//
//	Java 17.0.19 (/usr/lib/jvm/java-17) (Java-9-to-23: no ML-KEM ...): allows
//	Diffie-Hellman groups under 2048 bits (FFDH-1024: ...); allows SHA-1 ...
type hostFindings struct {
	// judged is the judgement being made: each verdict, by part and item.
	judged *judgement.Report

	nonCompliant itemList
	notCovered   itemList
	quantum      bool // a verdict gave QuantumReason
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

// judge records a verdict in the judgement, by the part and item it is
// about (see package judgement).
func (f *hostFindings) judge(part, item string, verdict Verdict) {
	f.judged.Add(part, item, verdict)
}

// note records the verdict on an item as a whole (a library, a key), if
// it needs attention.
func (f *hostFindings) note(item string, verdict Verdict) {
	f.noteAbout(item, "", verdict)
}

// noteAbout records a verdict on one thing about an item (a setting it
// allows), if it needs attention. An empty problem means the item itself.
func (f *hostFindings) noteAbout(item, problem string, verdict Verdict) {
	if strings.Contains(verdict.Reason, QuantumReason) {
		f.quantum = true
	}
	switch verdict.Classification {
	case NonCompliant:
		f.nonCompliant.add(item, problem, verdict.Reason)
	case Unclassified:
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
				parts = append(parts, strings.Join(quantum, ", ")+" ("+QuantumReason+")")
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
		if !strings.HasSuffix(part, ": "+QuantumReason) {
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

// opensshPrimitive gives the policy rule name for the OpenSSH server or
// client whose settings are at path, from its readiness answer: pq when it
// uses a post-quantum key exchange, noPQ when it does not, "" when that is
// not known (then it is not classified).
func opensshPrimitive(report *hostreport.Report, path, pq, noPQ string) string {
	if report.PQReadiness == nil {
		return ""
	}
	for _, part := range report.PQReadiness.Parts {
		if part.Protocol != "SSH" || part.Path != path {
			continue
		}
		switch part.PostQuantum {
		case hostreport.ReadyYes:
			return pq
		case hostreport.ReadyNo:
			return noPQ
		}
	}
	return ""
}

// JudgeHost judges a host report, and returns the verdicts. It also writes
// each verdict into the report's own fields and adds the findings to its
// lists (until the writers read the verdicts instead). The order of the
// calls below is the order of the findings.
func (p *Policy) JudgeHost(report *hostreport.Report) *judgement.Report {
	f := &hostFindings{judged: &judgement.Report{}}

	p.classifyLibraries(report, f)
	p.classifyDiskEncryption(report, f)
	p.classifyJava(report, f)
	p.classifyDotNetPrograms(report, f)
	p.classifyGoPrograms(report, f)
	p.classifyCryptoPolicy(report, f)
	p.classifySSHServers(report, f)
	p.classifyJavaLibraries(report, f)
	p.classifyOpenSSH(report, f)
	p.classifySSHClients(report, f)
	p.classifyVPN(report, f)
	p.classifySSHHostCertificates(report, f)
	p.classifySSHTrustedKeys(report, f)
	p.classifySChannelSettings(report, f)
	p.classifyTrustStores(report, f)
	p.classifyCertificates(report, f)
	p.classifyFiles(report, f)

	nonCompliant, notCovered := f.nonCompliant.lines(), f.notCovered.lines()
	report.NonCompliant = append(report.NonCompliant, nonCompliant...)
	report.NotCoveredByPolicy = append(report.NotCoveredByPolicy, notCovered...)
	f.judged.NonCompliant, f.judged.NotCovered = nonCompliant, notCovered
	if f.quantum {
		report.Notes = appendOnce(report.Notes, QuantumNote)
		f.judged.Notes = []string{QuantumNote}
	}
	return f.judged
}

// classifyLibraries classifies the cryptography libraries.
func (p *Policy) classifyLibraries(report *hostreport.Report, f *hostFindings) {
	// Libraries. Only those with primitives are classified: for the
	// others (GnuTLS, NSS and so on) the built-in policy has no version
	// rules yet, and saying "unclassified" for each would only be noise.
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if len(library.Primitives) == 0 {
			continue
		}
		verdict := p.Classify(ProtocolHost, library.Name, library.Primitives)
		library.Classification, library.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartLibrary, library.Path, verdict)
		f.note(hostreport.LibraryItem(*library), verdict)
	}
}

// classifyDiskEncryption classifies encrypted volumes and how they are
// unlocked.
func (p *Policy) classifyDiskEncryption(report *hostreport.Report, f *hostFindings) {
	// Encrypted volumes: the data cipher, and the public-key algorithm of
	// an unlock method (a curve, or RSA).
	if report.DiskEncryption != nil {
		for i := range report.DiskEncryption.Volumes {
			v := &report.DiskEncryption.Volumes[i]
			if len(v.Primitives) > 0 {
				verdict := p.Classify(ProtocolHost, v.Algorithm, v.Primitives)
				v.Classification, v.Reason = verdict.Classification, verdict.Reason
				f.judge(hostreport.PartDiskVolume, v.Device, verdict)
				f.note("Disk encryption: "+v.Algorithm+" ("+v.Device+")", verdict)
			}
			for k := range v.Unlock {
				method := &v.Unlock[k]
				if len(method.Primitives) == 0 {
					continue
				}
				verdict := p.ClassifyAs(ProtocolHost, UseKeyExchange, method.Type, method.Primitives)
				method.Classification, method.Reason = verdict.Classification, verdict.Reason
				f.judge(hostreport.PartDiskUnlock, hostreport.DiskUnlockItem(v.Device, method.Type), verdict)
				f.note("Disk unlock: "+method.Type+" ("+v.Device+")", verdict)
			}
		}
	}
}

// classifyJava classifies each Java installation.
func (p *Policy) classifyJava(report *hostreport.Report, f *hostFindings) {
	// Java: the version, and every weakness its settings do not fully
	// refuse.
	for i := range report.Java {
		j := &report.Java[i]
		where := hostreport.JavaItem(*j)
		if len(j.Primitives) > 0 {
			verdict := p.Classify(ProtocolHost, "Java", j.Primitives)
			j.Classification, j.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartJava, j.Path, verdict)
			f.note(where, verdict)
		}
		for k := range j.Checks {
			check := &j.Checks[k]
			if check.Status == "disabled" {
				continue
			}
			verdict := p.Classify(ProtocolHost, check.Name, check.Primitives)
			check.Classification, check.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartJavaCheck, hostreport.CheckItem(j.Path, check.Name), verdict)
			what := "allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.noteAbout(where, what, verdict)
		}
	}
}

// classifyDotNetPrograms classifies .NET Framework programs.
func (p *Policy) classifyDotNetPrograms(report *hostreport.Report, f *hostFindings) {
	// .NET Framework programs that stay below TLS 1.3.
	for i := range report.DotNetPrograms {
		d := &report.DotNetPrograms[i]
		verdict := p.Classify(ProtocolHost, ".NET", d.Primitives)
		d.Classification, d.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartDotNetProgram, d.Path, verdict)
		f.note(hostreport.DotNetItem(*d), verdict)
	}
}

// classifyGoPrograms classifies Go programs.
func (p *Policy) classifyGoPrograms(report *hostreport.Report, f *hostFindings) {
	// Go programs found by the disk search: what their TLS offers by
	// default, and each older behaviour they still allow.
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		where := hostreport.GoItem(*g)
		if len(g.Primitives) > 0 {
			verdict := p.Classify(ProtocolHost, "Go", g.Primitives)
			g.Classification, g.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartGoProgram, g.Path, verdict)
			f.note(where, verdict)
		}
		for k := range g.Checks {
			check := &g.Checks[k]
			if check.Status != "allowed" {
				continue
			}
			verdict := p.Classify(ProtocolHost, check.Name, check.Primitives)
			check.Classification, check.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartGoCheck, hostreport.CheckItem(g.Path, check.Name), verdict)
			f.noteAbout(where, "allows "+check.Name+" ("+check.Setting+")", verdict)
		}
	}
}

// classifyCryptoPolicy classifies what the crypto policy allows.
func (p *Policy) classifyCryptoPolicy(report *hostreport.Report, f *hostFindings) {
	// The crypto policy's algorithms, as the network scan classifies
	// them.
	if c := report.CryptoPolicy; c != nil {
		lists := []struct {
			protocol   string
			use        string // see ClassifyAs
			what       string
			part       string
			algorithms []hostreport.Algorithm
		}{
			{ProtocolTLS, "", "allows TLS version", hostreport.PartPolicyTLSVersion, c.TLSVersions},
			{ProtocolTLS, UseKeyExchange, "allows TLS group", hostreport.PartPolicyTLSGroup, c.TLSGroups},
			{ProtocolTLS, UseEndEntity, "allows TLS signature scheme", hostreport.PartPolicyTLSScheme, c.TLSSignatureSchemes},
			{ProtocolSSH, UseKeyExchange, "allows SSH server key exchange", hostreport.PartPolicySSHKex, c.SSHServerKeyExchange},
			{ProtocolSSH, UseEndEntity, "allows SSH server host key algorithm", hostreport.PartPolicySSHHostKey, c.SSHServerHostKeys},
			{ProtocolTLS, UseKeyExchange, "allows GnuTLS group", hostreport.PartPolicyGnuTLSGroup, c.GnuTLSGroups},
			{ProtocolTLS, UseKeyExchange, "allows NSS group", hostreport.PartPolicyNSSGroup, c.NSSGroups},
			{ProtocolSSH, UseKeyExchange, "allows libssh key exchange", hostreport.PartPolicyLibsshKex, c.LibsshKeyExchange},
			{ProtocolSSH, UseKeyExchange, "allows SSH client key exchange", hostreport.PartPolicySSHClientKex, c.SSHClientKeyExchange},
		}
		for _, list := range lists {
			for i := range list.algorithms {
				algorithm := &list.algorithms[i]
				verdict := p.ClassifyAs(list.protocol, list.use, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.judge(list.part, algorithm.Name, verdict)
				f.noteAbout("Crypto policy "+c.Name, list.what+" "+algorithm.Name, verdict)
			}
		}
	}
}

// classifySSHServers classifies what each sshd_config allows, and the
// server's host keys.
func (p *Policy) classifySSHServers(report *hostreport.Report, f *hostFindings) {
	// What sshd_config itself allows.
	for _, server := range report.SSHServers {
		for i := range server.KeyExchange {
			algorithm := &server.KeyExchange[i]
			verdict := p.ClassifyAs(ProtocolSSH, UseKeyExchange, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartSSHDKex, algorithm.Name, verdict)
			f.note(server.KexSetIn+" allows SSH server key exchange: "+algorithm.Name, verdict)
		}
		for i := range server.HostKeyAlgorithms {
			algorithm := &server.HostKeyAlgorithms[i]
			verdict := p.ClassifyAs(ProtocolSSH, UseEndEntity, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartSSHDHostAlgo, algorithm.Name, verdict)
			f.note(server.HostKeyAlgorithmsSetIn+" allows SSH server host key algorithm: "+algorithm.Name, verdict)
		}
		classifySSHSymmetric(p, f, server.CiphersSetIn, "SSH server", hostreport.PartSSHDCipher, server.Ciphers, server.MACsSetIn, hostreport.PartSSHDMAC, server.MACs)
		for i := range server.HostKeys {
			key := &server.HostKeys[i]
			if key.Type == "" {
				continue
			}
			name := key.Kind
			if key.Bits > 0 {
				name += " " + strconv.Itoa(key.Bits)
			}
			verdict := p.ClassifyAs(ProtocolSSH, UseEndEntity, name, key.Algorithm.Primitives)
			key.Algorithm.Classification, key.Algorithm.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartSSHDHostKey, key.Path, verdict)
			f.note("SSH server host key "+key.Path+": "+name, verdict)
		}
	}
}

// classifyJavaLibraries classifies the libraries found in Java archives.
func (p *Policy) classifyJavaLibraries(report *hostreport.Report, f *hostFindings) {
	// Bouncy Castle's algorithms part, judged on having ML-KEM's classes,
	// and its TLS part, judged on what its TLS offers by default. The
	// other parts (bcpkix, bcmail, ...) hold no algorithms of their own,
	// and the other libraries found in archives have no rules yet.
	for i := range report.JavaLibraries {
		l := &report.JavaLibraries[i]
		var primitive string
		switch part := hostreport.JavaLibraryPart(*l); {
		case hostreport.IsBouncyCastleTLS(*l):
			primitive = hostreport.BouncyCastleTLSPrimitive(*l)
		case l.Name != "Bouncy Castle" || (part != "bcprov" && part != "bc-fips"):
			continue
		case slices.Contains(l.Capabilities, "ML-KEM"):
			primitive = hostreport.PrimitiveBouncyCastlePQ
		default:
			primitive = hostreport.PrimitiveBouncyCastleNoPQ
		}
		verdict := p.Classify(ProtocolHost, l.Name, []string{primitive})
		l.Classification, l.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartJavaLibrary, hostreport.JavaLibraryPath(*l), verdict)
		f.note(hostreport.JavaLibraryItem(*l), verdict)
	}
}

// classifyOpenSSH classifies the OpenSSH servers and clients themselves.
func (p *Policy) classifyOpenSSH(report *hostreport.Report, f *hostFindings) {
	// OpenSSH itself, judged on the key exchanges it really uses: its
	// built-in list, or what its settings make of it. Without this, an
	// sshd_config that sets nothing would leave sshd unjudged.
	for i := range report.SSHServers {
		server := &report.SSHServers[i]
		if primitive := opensshPrimitive(report, server.Path, hostreport.PrimitiveSSHServerPQ, hostreport.PrimitiveSSHServerNoPQ); primitive != "" {
			verdict := p.Classify(ProtocolHost, "OpenSSH server", []string{primitive})
			server.Classification, server.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartOpenSSHServer, server.Path, verdict)
			f.note(hostreport.OpenSSHServerItem(*server), verdict)
		}
	}
	for i := range report.SSHClients {
		client := &report.SSHClients[i]
		if primitive := opensshPrimitive(report, client.Path, hostreport.PrimitiveSSHClientPQ, hostreport.PrimitiveSSHClientNoPQ); primitive != "" {
			verdict := p.Classify(ProtocolHost, "OpenSSH client", []string{primitive})
			client.Classification, client.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartOpenSSHClient, client.Path, verdict)
			f.note(hostreport.OpenSSHClientItem(*client), verdict)
		}
	}
}

// classifySSHClients classifies what each ssh_config allows.
func (p *Policy) classifySSHClients(report *hostreport.Report, f *hostFindings) {
	// What ssh_config itself allows.
	for _, client := range report.SSHClients {
		for i := range client.KeyExchange {
			algorithm := &client.KeyExchange[i]
			verdict := p.ClassifyAs(ProtocolSSH, UseKeyExchange, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartSSHClientKex, algorithm.Name, verdict)
			f.note(client.KexSetIn+" allows SSH client key exchange: "+algorithm.Name, verdict)
		}
		classifySSHSymmetric(p, f, client.CiphersSetIn, "SSH client", hostreport.PartSSHCipher, client.Ciphers, client.MACsSetIn, hostreport.PartSSHMAC, client.MACs)
	}
}

// classifyVPN classifies what the VPN settings allow.
func (p *Policy) classifyVPN(report *hostreport.Report, f *hostFindings) {
	// What the VPN settings allow (vpn.go): IPsec key exchanges by the IKE
	// rules, and WireGuard's X25519.
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			for i := range c.KeyExchange {
				algorithm := &c.KeyExchange[i]
				verdict := p.ClassifyAs(ProtocolIKE, UseKeyExchange, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.judge(hostreport.PartVPNKex, algorithm.Name, verdict)
				f.note(c.ProposalsSetIn+" allows "+c.Software+" key exchange: "+algorithm.Name, verdict)
			}
		}
		for _, t := range report.VPN.WireGuard {
			for i := range t.KeyExchange {
				algorithm := &t.KeyExchange[i]
				verdict := p.ClassifyAs(ProtocolIKE, UseKeyExchange, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.judge(hostreport.PartWireGuardKex, algorithm.Name, verdict)
				f.note(t.File+" uses WireGuard key exchange: "+algorithm.Name, verdict)
			}
		}
	}
}

// classifySSHHostCertificates classifies SSH host certificates.
func (p *Policy) classifySSHHostCertificates(report *hostreport.Report, f *hostFindings) {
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
			verdict := p.ClassifyAs(ProtocolSSH, UseEndEntity, key, cert.Key.Primitives)
			cert.Key.Classification, cert.Key.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartHostCertKey, cert.Path, verdict)
			f.note("SSH host certificate "+cert.Path+" key: "+key, verdict)

			authority := certinfo.KeyText(cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve)
			verdict = p.ClassifyAs(ProtocolSSH, UseCertificateAuthorityRoot, authority, cert.Authority.Primitives)
			cert.Authority.Classification, cert.Authority.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartHostCertAuthority, cert.Path, verdict)
			f.note("SSH host certificate "+cert.Path+" authority key: "+authority, verdict)
		}
	}
}

// classifySSHTrustedKeys classifies the keys sshd and ssh trust: certificate
// authorities and authorized keys.
func (p *Policy) classifySSHTrustedKeys(report *hostreport.Report, f *hostFindings) {
	// Authority keys sshd and ssh trust to sign certificates: clients and
	// users are let in on their strength, so they are roots.
	for _, server := range report.SSHServers {
		for i := range server.UserCAKeys {
			classifySSHAuthority(&server.UserCAKeys[i], p, f, hostreport.PartUserCA, "SSH user certificate authority key in")
		}
		if server.AuthorizedKeys != nil {
			classifyAuthorizedKeys(server.AuthorizedKeys, p, f)
		}
	}
	for _, client := range report.SSHClients {
		for i := range client.HostAuthorities {
			classifySSHAuthority(&client.HostAuthorities[i], p, f, hostreport.PartHostCA, "SSH host certificate authority key in")
		}
	}
}

// classifySSHAuthority classifies one certificate authority key. what says
// what trusts it, for the finding.
func classifySSHAuthority(key *hostreport.SSHAuthorityKey, p *Policy, f *hostFindings, part, what string) {
	if key.Note != "" {
		return
	}
	name := certinfo.KeyText(key.Kind, key.Bits, key.Curve)
	verdict := p.ClassifyAs(ProtocolSSH, UseCertificateAuthorityRoot, name, key.Algorithm.Primitives)
	key.Algorithm.Classification, key.Algorithm.Reason = verdict.Classification, verdict.Reason
	f.judge(part, hostreport.AuthorityItem(key.File, name), verdict)
	f.note(what+" "+key.File+": "+name, verdict)
}

// classifySChannelSettings classifies what Windows' SChannel allows.
func (p *Policy) classifySChannelSettings(report *hostreport.Report, f *hostFindings) {
	// SChannel: every protocol version, suite, group and signature scheme
	// that can be used, as the network scan classifies them, and the
	// smallest keys accepted where suites using them are on.
	if s := report.SChannel; s != nil {
		for i := range s.Protocols {
			version := &s.Protocols[i]
			classifySChannel(f, p, "", hostreport.PartSChannelProtocol, hostreport.ProtocolSideItem(version.Name, version.Side), version, "allows "+version.Name+" ("+version.Side+")")
		}
		lists := []struct {
			use     string // see ClassifyAs
			what    string
			part    string
			entries []hostreport.SChannelEntry
		}{
			{"", "allows cipher suite ", hostreport.PartSChannelSuite, s.CipherSuites},
			{UseKeyExchange, "allows group ", hostreport.PartSChannelGroup, s.Groups},
			{UseEndEntity, "allows signature scheme ", hostreport.PartSChannelScheme, s.SignatureSchemes},
		}
		for _, list := range lists {
			for i := range list.entries {
				classifySChannel(f, p, list.use, list.part, list.entries[i].Name, &list.entries[i], list.what+list.entries[i].Name)
			}
		}
		for i := range s.KeySizes {
			k := &s.KeySizes[i]
			if len(k.Primitives) == 0 {
				continue
			}
			verdict := p.Classify(ProtocolTLS, k.Name, k.Primitives)
			k.Classification, k.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartSChannelKeySize, hostreport.KeySizeItem(k.Name, k.Bits), verdict)
			f.noteAbout("SChannel", "accepts keys down to "+strconv.Itoa(k.Bits)+" bits for "+k.Name+" ("+k.Setting+")", verdict)
		}
	}
}

// classifySChannel classifies one SChannel entry that can be used:
// enabled, or used when an application asks for it (which the finding
// says). Disabled and unsupported entries are not classified.
func classifySChannel(f *hostFindings, p *Policy, use, part, item string, e *hostreport.SChannelEntry, what string) {
	if e.Status != hostreport.StatusEnabled && e.Status != hostreport.StatusOnRequest {
		return
	}
	verdict := p.ClassifyAs(ProtocolTLS, use, e.Name, e.Primitives)
	e.Classification, e.Reason = verdict.Classification, verdict.Reason
	f.judge(part, item, verdict)
	if e.Status == hostreport.StatusOnRequest {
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
func (p *Policy) classifyTrustStores(report *hostreport.Report, f *hostFindings) {
	order := []string{}
	stores := map[string][]string{}
	verdicts := map[string]Verdict{}
	names := map[string]string{}
	for i := range report.TrustStores {
		store := &report.TrustStores[i]
		for k := range store.Roots {
			root := &store.Roots[k]
			key := &root.PublicKey
			// Named as the network scan names a root's key.
			verdict := p.ClassifyAs(ProtocolTLS, UseCertificateAuthorityRoot,
				hostreport.KeyText(*key)+" in root CA certificate "+hostreport.RootName(*root),
				certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartTrustedRoot, root.SHA256Fingerprint, verdict)
			fingerprint := root.SHA256Fingerprint
			if _, seen := verdicts[fingerprint]; !seen {
				order = append(order, fingerprint)
				verdicts[fingerprint] = verdict
				names[fingerprint] = hostreport.RootName(*root) + " (" + hostreport.KeyText(*key) + " key)"
			}
			stores[fingerprint] = append(stores[fingerprint], store.Path)
		}
	}
	for _, fingerprint := range order {
		f.note("Trusted root CA "+names[fingerprint]+" in "+strings.Join(stores[fingerprint], ", "), verdicts[fingerprint])
	}
}

// classifyCertificates classifies the key and signature of each of the
// machine's own certificates that has not expired, and of the issuers
// above it, as the network scan does for a server's chain: the
// certificate itself as an end-entity, the others by their role. A
// self-signed certificate's signature is not classified. A root's key is
// already a finding under its trust store, so only the other issuers get
// findings of their own; the fields of every link are filled in.
func (p *Policy) classifyCertificates(report *hostreport.Report, f *hostFindings) {
	for i := range report.Certificates {
		c := &report.Certificates[i]
		if c.Expired {
			continue
		}
		where := "certificate " + c.Subject + " (" + c.Store + ")"

		key := &c.PublicKey
		verdict := p.ClassifyAs(ProtocolTLS, UseEndEntity, hostreport.KeyText(*key)+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartMachineKey, c.SHA256Fingerprint, verdict)
		f.note("Machine "+where+": key "+hostreport.KeyText(*key), verdict)

		if !c.SelfSigned {
			verdict = p.ClassifyAs(ProtocolTLS, UseEndEntity, certinfo.SignatureText(c.SignatureAlgorithm, c.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
			c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
			f.judge(hostreport.PartMachineSignature, c.SHA256Fingerprint, verdict)
			f.note("Machine "+where+": signature "+certinfo.SignatureText(c.SignatureAlgorithm, c.IssuerKey), verdict)
		}

		for j := range c.Chain {
			link := &c.Chain[j]
			use, role := UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if link.Root {
				use, role = UseCertificateAuthorityRoot, "root CA certificate "
			}
			role += link.Subject
			key := &link.PublicKey
			verdict := p.ClassifyAs(ProtocolTLS, use, hostreport.KeyText(*key)+" in "+role,
				certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			f.judge(link.KeyPart(), link.SHA256Fingerprint, verdict)
			if !link.Root {
				f.note("Machine "+where+": "+role+" key "+hostreport.KeyText(*key), verdict)
				sig := p.ClassifyAs(ProtocolTLS, use, certinfo.SignatureName(link.SignatureAlgorithm)+" on "+role,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				link.SignatureClass, link.SignatureReason = sig.Classification, sig.Reason
				f.judge(hostreport.PartChainIntermediateSig, link.SHA256Fingerprint, sig)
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
func (p *Policy) classifyFiles(report *hostreport.Report, f *hostFindings) {
	for _, list := range [][]hostreport.CertificateFile{report.CertificateFiles, report.StoreCertificates} {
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
func classifyKernelKeys(k *hostreport.KernelKeysReport, p *Policy, f *hostFindings) {
	if k.Hash != "" {
		verdict := p.Classify(ProtocolTLS, k.Hash, []string{k.Hash})
		k.HashClassification, k.HashReason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartKernelHash, k.Hash, verdict)
		f.noteAbout("Kernel module signatures", "hash "+k.Hash, verdict)
	}
	for i := range k.Keys {
		key := &k.Keys[i]
		primitives := certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve)
		if key.Algorithm == "RSA" && key.Bits == 0 {
			primitives = []string{"RSA"}
		}
		text := certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)
		verdict := p.ClassifyAs(ProtocolTLS, UseSoftwareSigning, text+" in "+kernelKeyItem(*key), primitives)
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartKernelKey, hostreport.KernelKeyItem(key.Keyring, key.Name, text), verdict)
		f.noteAbout(kernelKeyItem(*key), "key "+text, verdict)
	}
}

// kernelKeyItem names a kernel key in the findings ("Kernel key in
// .builtin_trusted_keys (AlmaLinux kernel signing key)").
func kernelKeyItem(k hostreport.KernelKey) string {
	return "Kernel key in " + k.Keyring + " (" + k.Name + ")"
}

// classifySigningKey classifies a package-signing key as a
// "software-signing" key. Expired and revoked keys sign nothing the
// machine accepts and are not classified.
func classifySigningKey(k *hostreport.SigningKey, p *Policy, f *hostFindings) {
	if k.Algorithm == "" || k.Expired || k.Revoked {
		return
	}
	text := certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)
	verdict := p.ClassifyAs(ProtocolTLS, UseSoftwareSigning, text+" "+signingKeyItem(*k),
		certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve))
	k.Classification, k.Reason = verdict.Classification, verdict.Reason
	f.judge(hostreport.PartSigningKey, hostreport.SigningKeyItem(*k, text), verdict)
	f.noteAbout(signingKeyItem(*k), "key "+text, verdict)
}

// classifySecureBootKey classifies a Secure Boot key, past its end date
// or not: firmware does not check dates. Only the key is classified: the
// certificate is trusted because it is in the variable, not because of
// its signature, as for a root.
func classifySecureBootKey(k *hostreport.SecureBootKey, p *Policy, f *hostFindings) {
	if k.PublicKey == nil {
		return
	}
	text := hostreport.KeyText(*k.PublicKey)
	verdict := p.ClassifyAs(ProtocolTLS, UseSoftwareSigning, text+" in "+secureBootKeyItem(*k),
		certinfo.KeyPrimitives(k.PublicKey.Algorithm, k.PublicKey.Bits, k.PublicKey.Curve))
	k.PublicKey.Classification, k.PublicKey.Reason = verdict.Classification, verdict.Reason
	f.judge(hostreport.PartSecureBootKey, hostreport.SecureBootItem(k.Variable, k.SHA256Fingerprint), verdict)
	f.noteAbout(secureBootKeyItem(*k), "key "+text, verdict)
}

// signingKeyItem names a package-signing key in the findings ("Package
// signing key (apt) 6ED0E7B82643E131 (Debian Archive Automatic Signing
// Key...)").
func signingKeyItem(k hostreport.SigningKey) string {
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
func secureBootKeyItem(k hostreport.SecureBootKey) string {
	name := hostreport.ShortName(k.Subject)
	if name == "" {
		name = k.Kind + " key " + k.SHA256Fingerprint[:min(16, len(k.SHA256Fingerprint))]
	}
	return "Secure Boot " + k.Variable + " key (" + name + ")"
}

// classifyCertificateFile classifies one certificate found in a file or a
// Windows store (see classifyFiles).
func classifyCertificateFile(c *hostreport.CertificateFile, p *Policy, f *hostFindings) {
	if c.PublicKey == nil || c.Expired {
		return
	}
	use, role := UseEndEntity, "certificate "
	switch {
	case c.CA && c.SelfSigned:
		use, role = UseCertificateAuthorityRoot, "root CA certificate "
	case c.CA:
		use, role = UseCertificateAuthorityIntermediate, "intermediate CA certificate "
	}
	item := hostreport.CertificateFileItem(*c)
	key := c.PublicKey
	verdict := p.ClassifyAs(ProtocolTLS, use, hostreport.KeyText(*key)+" in "+role+c.Subject,
		certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
	key.Classification, key.Reason = verdict.Classification, verdict.Reason
	f.judge(hostreport.PartCertificateFileKey, c.SHA256Fingerprint, verdict)
	f.noteAbout(item, "key "+hostreport.KeyText(*key), verdict)
	if !c.SelfSigned {
		verdict = p.ClassifyAs(ProtocolTLS, use, certinfo.SignatureName(c.SignatureAlgorithm)+" on "+role+c.Subject,
			certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
		c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartCertificateFileSig, c.SHA256Fingerprint, verdict)
		f.noteAbout(item, "signature "+certinfo.SignatureName(c.SignatureAlgorithm), verdict)
	}
}

// classifyKeyFile classifies one private key file.
func classifyKeyFile(k *hostreport.KeyFile, p *Policy, f *hostFindings) {
	if k.Algorithm == "" || strings.HasPrefix(k.Algorithm, "not known") {
		return // encrypted PKCS #8: the kind of key is not known
	}
	protocol := ProtocolTLS
	if k.SSHType != "" {
		protocol = ProtocolSSH
	}
	text := certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)
	verdict := p.ClassifyAs(protocol, UseEndEntity, text+" in key file "+k.Path,
		certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve))
	k.Classification, k.Reason = verdict.Classification, verdict.Reason
	f.judge(hostreport.PartKeyFile, hostreport.KeyFileItem(k.Path, text), verdict)
	f.noteAbout(hostreport.PrivateKeyFileItem(*k), "key "+text, verdict)
}

// classifySSHSymmetric classifies the ciphers and MACs an SSH server's or
// client's settings allow, as the network scan does (see
// applySSHSymmetric). who is "SSH server" or "SSH client".
func classifySSHSymmetric(p *Policy, f *hostFindings, ciphersSetIn, who string, cipherPart string, ciphers []hostreport.Algorithm, macsSetIn, macPart string, macs []hostreport.Algorithm) {
	for _, list := range []struct {
		setIn, what, part string
		algorithms        []hostreport.Algorithm
	}{
		{ciphersSetIn, "cipher", cipherPart, ciphers},
		{macsSetIn, "MAC", macPart, macs},
	} {
		for i := range list.algorithms {
			algorithm := &list.algorithms[i]
			verdict := p.ClassifyAs(ProtocolSSH, "", algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.judge(list.part, algorithm.Name, verdict)
			f.note(list.setIn+" allows "+who+" "+list.what+": "+algorithm.Name, verdict)
		}
	}
}

// JudgeLoginKey is the policy's verdict on a key that can log in.
func (p *Policy) JudgeLoginKey(algorithm string, bits int, curve string) Verdict {
	return p.ClassifyAs(ProtocolSSH, UseEndEntity, certinfo.KeyText(algorithm, bits, curve),
		certinfo.KeyPrimitives(algorithm, bits, curve))
}

// classifyAuthorizedKeys classifies the lists sortAuthorizedKeys made of
// the keys that can log in.
func classifyAuthorizedKeys(a *hostreport.AuthorizedKeys, p *Policy, f *hostFindings) {
	judge := func(use, algorithm string, bits int, curve string) Verdict {
		return p.ClassifyAs(ProtocolSSH, use, certinfo.KeyText(algorithm, bits, curve),
			certinfo.KeyPrimitives(algorithm, bits, curve))
	}
	for i := range a.Kinds {
		kind := &a.Kinds[i]
		verdict := judge(UseEndEntity, kind.Algorithm, kind.Bits, kind.Curve)
		kind.Classification, kind.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartAuthorizedKind, kind.Key, verdict)
	}
	for i := range a.Poor {
		k := &a.Poor[i]
		verdict := judge(UseEndEntity, k.Algorithm, k.Bits, k.Curve)
		k.Classification, k.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartPoorAuthorized, k.Key, verdict)
		f.noteAbout("SSH authorized keys of "+k.User+" in "+k.File, "key "+k.Key, verdict)
	}
	for i := range a.Authorities {
		k := &a.Authorities[i]
		verdict := judge(UseCertificateAuthorityRoot, k.Algorithm, k.Bits, k.Curve)
		k.Classification, k.Reason = verdict.Classification, verdict.Reason
		f.judge(hostreport.PartAuthorizedAuthority, k.Key, verdict)
		f.noteAbout("SSH authorized keys of "+k.User+" in "+k.File, "certificate authority key "+k.Key, verdict)
	}
}

// IsPoorKey says whether a key's verdict rejects it for a reason other
// than being quantum-vulnerable: a reason of the policy's own ("RSA key
// too small", "deprecated"), or a kind of key the policy does not know.
// The reasons of the primitives are joined as "RSA: quantum-vulnerable;
// RSA-1024: RSA key too small".
func IsPoorKey(verdict Verdict) bool {
	switch verdict.Classification {
	case Unclassified:
		return true
	case NonCompliant:
	default:
		return false
	}
	for _, part := range strings.Split(verdict.Reason, "; ") {
		if _, text, found := strings.Cut(part, ": "); found {
			part = text
		}
		if part != QuantumReason {
			return true
		}
	}
	return false
}
