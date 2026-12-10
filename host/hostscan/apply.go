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

	"github.com/clavesight/clavesight/host/sysconfig"
	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// findings collects the summary lists.
type findings struct {
	nonCompliant []string
	notCovered   []string
	quantum      bool // a verdict gave policy.QuantumReason
}

// note records one verdict in the summary lists if it needs attention.
func (f *findings) note(what string, verdict policy.Verdict) {
	line := what
	if verdict.Reason != "" {
		line += " (" + verdict.Reason + ")"
	}
	if strings.Contains(verdict.Reason, policy.QuantumReason) {
		f.quantum = true
	}
	switch verdict.Classification {
	case policy.NonCompliant:
		f.nonCompliant = append(f.nonCompliant, line)
	case policy.Unclassified:
		f.notCovered = append(f.notCovered, line)
	}
}

// classify applies the policy to the whole report.
func classify(report *Report, p *policy.Policy) {
	f := &findings{}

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
		f.note("Library: "+strings.TrimSpace(library.Name+" "+library.UpstreamVersion)+" ("+library.Path+")", verdict)
	}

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

	// Java: the version, and every weakness its settings do not fully
	// refuse.
	for i := range report.Java {
		j := &report.Java[i]
		where := strings.TrimSpace("Java "+j.Version) + " (" + j.Path + ")"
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
			what := where + " allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.note(what, verdict)
		}
	}

	// .NET Framework programs that stay below TLS 1.3.
	for i := range report.DotNetPrograms {
		d := &report.DotNetPrograms[i]
		verdict := p.Classify(policy.ProtocolHost, ".NET", d.Primitives)
		d.Classification, d.Reason = verdict.Classification, verdict.Reason
		f.note(".NET Framework program "+d.Path+" ("+d.Why+")", verdict)
	}

	// Go programs found by the disk search: what their TLS offers by
	// default, and each older behaviour they still allow.
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		where := "Go program " + g.Path + " (" + g.GoVersion + ")"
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
			f.note(where+" allows "+check.Name+" ("+check.Setting+")", verdict)
		}
	}

	// The crypto policy's algorithms, as the network scan classifies
	// them.
	if c := report.CryptoPolicy; c != nil {
		lists := []struct {
			protocol   string
			use        string // see policy.ClassifyAs
			what       string
			algorithms []Algorithm
		}{
			{policy.ProtocolTLS, "", "Crypto policy allows TLS version", c.TLSVersions},
			{policy.ProtocolTLS, policy.UseKeyExchange, "Crypto policy allows TLS group", c.TLSGroups},
			{policy.ProtocolTLS, policy.UseEndEntity, "Crypto policy allows TLS signature scheme", c.TLSSignatureSchemes},
			{policy.ProtocolSSH, policy.UseKeyExchange, "Crypto policy allows SSH server key exchange", c.SSHServerKeyExchange},
			{policy.ProtocolSSH, policy.UseEndEntity, "Crypto policy allows SSH server host key algorithm", c.SSHServerHostKeys},
			{policy.ProtocolTLS, policy.UseKeyExchange, "Crypto policy allows GnuTLS group", c.GnuTLSGroups},
			{policy.ProtocolTLS, policy.UseKeyExchange, "Crypto policy allows NSS group", c.NSSGroups},
			{policy.ProtocolSSH, policy.UseKeyExchange, "Crypto policy allows libssh key exchange", c.LibsshKeyExchange},
			{policy.ProtocolSSH, policy.UseKeyExchange, "Crypto policy allows SSH client key exchange", c.SSHClientKeyExchange},
		}
		for _, list := range lists {
			for i := range list.algorithms {
				algorithm := &list.algorithms[i]
				verdict := p.ClassifyAs(list.protocol, list.use, algorithm.Name, algorithm.Primitives)
				algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
				f.note(list.what+": "+algorithm.Name, verdict)
			}
		}
	}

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

	// What ssh_config itself allows.
	for _, client := range report.SSHClients {
		for i := range client.KeyExchange {
			algorithm := &client.KeyExchange[i]
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			algorithm.Classification, algorithm.Reason = verdict.Classification, verdict.Reason
			f.note(client.KexSetIn+" allows SSH client key exchange: "+algorithm.Name, verdict)
		}
	}

	// Host certificates: the host key inside is an end-entity key, and the
	// certificate authority's key that signed it is trusted directly by
	// clients, so it is classified as a root.
	for _, server := range report.SSHServers {
		for i := range server.HostCertificates {
			cert := &server.HostCertificates[i]
			if cert.Note != "" {
				continue
			}
			key := keyName(cert.KeyKind, cert.Bits)
			verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseEndEntity, key, cert.Key.Primitives)
			cert.Key.Classification, cert.Key.Reason = verdict.Classification, verdict.Reason
			f.note("SSH host certificate "+cert.Path+" key: "+key, verdict)

			authority := keyName(cert.AuthorityKind, cert.AuthorityBits)
			verdict = p.ClassifyAs(policy.ProtocolSSH, policy.UseCertificateAuthorityRoot, authority, cert.Authority.Primitives)
			cert.Authority.Classification, cert.Authority.Reason = verdict.Classification, verdict.Reason
			f.note("SSH host certificate "+cert.Path+" authority key: "+authority, verdict)
		}
	}

	// Authority keys sshd and ssh trust to sign certificates: clients and
	// users are let in on their strength, so they are roots.
	classifyAuthority := func(key *SSHAuthorityKey, what string) {
		if key.Note != "" {
			return
		}
		name := keyName(key.Kind, key.Bits)
		verdict := p.ClassifyAs(policy.ProtocolSSH, policy.UseCertificateAuthorityRoot, name, key.Algorithm.Primitives)
		key.Algorithm.Classification, key.Algorithm.Reason = verdict.Classification, verdict.Reason
		f.note(what+" "+key.File+": "+name, verdict)
	}
	for _, server := range report.SSHServers {
		for i := range server.UserCAKeys {
			classifyAuthority(&server.UserCAKeys[i], "SSH user certificate authority key in")
		}
	}
	for _, client := range report.SSHClients {
		for i := range client.HostAuthorities {
			classifyAuthority(&client.HostAuthorities[i], "SSH host certificate authority key in")
		}
	}

	// SChannel: every protocol version, suite, group and signature scheme
	// that can be used, as the network scan classifies them, and the
	// smallest keys accepted where suites using them are on.
	if s := report.SChannel; s != nil {
		for i := range s.Protocols {
			version := &s.Protocols[i]
			classifySChannel(f, p, "", version, "SChannel ("+version.Side+") allows "+version.Name)
		}
		lists := []struct {
			use     string // see policy.ClassifyAs
			what    string
			entries []SChannelEntry
		}{
			{"", "SChannel allows cipher suite ", s.CipherSuites},
			{policy.UseKeyExchange, "SChannel allows group ", s.Groups},
			{policy.UseEndEntity, "SChannel allows signature scheme ", s.SignatureSchemes},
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
			f.note("SChannel accepts keys down to "+strconv.Itoa(k.Bits)+" bits for "+k.Name+" ("+k.Setting+")", verdict)
		}
	}

	classifyTrustStores(report, p, f)
	classifyCertificates(report, p, f)

	report.NonCompliant = append(report.NonCompliant, f.nonCompliant...)
	if f.quantum && !slices.Contains(report.Notes, policy.QuantumNote) {
		report.Notes = append(report.Notes, policy.QuantumNote)
	}
	report.NotCoveredByPolicy = append(report.NotCoveredByPolicy, f.notCovered...)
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
	f.note(what, verdict)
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
				policy.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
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
func keyText(key tlsscan.PublicKeyReport) string {
	switch {
	case key.Curve != "":
		return key.Algorithm + " " + key.Curve
	case key.Bits > 0 && key.Algorithm == "RSA":
		return key.Algorithm + " " + strconv.Itoa(key.Bits) + " bits"
	}
	return key.Algorithm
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
			policy.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.note("Machine "+where+": key "+keyText(*key), verdict)

		if !c.SelfSigned {
			verdict = p.ClassifyAs(policy.ProtocolTLS, policy.UseEndEntity, policy.SignatureText(c.SignatureAlgorithm, c.IssuerKey)+" on "+where,
				policy.CertificateSignaturePrimitives(c.SignatureAlgorithm))
			c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
			f.note("Machine "+where+": signature "+policy.SignatureText(c.SignatureAlgorithm, c.IssuerKey), verdict)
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
				policy.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			if !link.Root {
				f.note("Machine "+where+": "+role+" key "+keyText(*key), verdict)
				sig := p.ClassifyAs(policy.ProtocolTLS, use, link.SignatureAlgorithm+" on "+role,
					policy.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				link.SignatureClass, link.SignatureReason = sig.Classification, sig.Reason
				f.note("Machine "+where+": "+role+" signature "+link.SignatureAlgorithm, sig)
			}
		}
	}
}

// keyName writes a key as "RSA 3072" or "Ed25519".
func keyName(kind string, bits int) string {
	if bits > 0 {
		return kind + " " + strconv.Itoa(bits)
	}
	return kind
}

// Reclassify classifies a host report again with a policy; see
// scanner.Reclassify.
func Reclassify(report *Report, p *policy.Policy) {
	classify(report, p)
}
