// Package ssh judges, summarises, draws and exports what was found of SSH servers and
// clients (see package subject). Package scan/protocols/ssh finds it.
package ssh

// This file makes an SSH server a subject. An SSH client is one too
// (clientsubject.go), which shares the judging and the CBOM of the ciphers, MACs
// and compression with it (JudgeSymmetric, SymmetricAssets).

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// Name is the subject's name: the key of its verdicts in the JSON, and
// the name a policy file gives its algorithm rules under.
const Name = netreport.ProtocolSSH

// Subject is SSH as a subject. It holds nothing: every method works on the
// report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Scannable = Subject{}
	_ subject.Ranked    = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.SSH != nil }

// The protocol: how an SSH server is found and scanned. A server speaks
// first, with a banner that starts "SSH-", so no port is guessed.

func (Subject) Protocol() string         { return Name }
func (Subject) Service(string) string    { return "SSH" }
func (Subject) UDPPorts() []string       { return nil }
func (Subject) Ports() []string          { return nil }
func (Subject) Greeting() string         { return "SSH-" }
func (Subject) AlgorithmNames() []string { return sshreport.AllAlgorithmNames() }

// BestFirst is the order the findings are listed in, whatever order the
// server sent its lists in.
func (Subject) BestFirst() []string { return sshreport.BestFirst() }

// Judge classifies everything in the report: each key exchange method,
// host key algorithm, cipher and MAC, and each host key with the
// certificate authority key of its certificate, if it has one.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	ssh := report.SSH
	classify := func(use, category, name string, primitives []string) judgement.Verdict {
		verdict := c.ClassifyAs(Name, use, name, primitives)
		f.Note(category, name, verdict)
		return verdict
	}

	// The client's list decides which method is used (RFC 4253, section 7.1),
	// so a server that has a post-quantum one has done its part.
	fallback := subject.FallbackIfAny(c, Name, exchanges(ssh.KeyExchange))
	for i := range ssh.KeyExchange {
		a := &ssh.KeyExchange[i]
		verdict := fallback.Classify(c, Name, subject.UseKeyExchange, a.Name, a.Primitives)
		f.Note("Key exchange", a.Name, verdict)
		f.Judge(sshreport.PartKeyExchange, a.Name, verdict)
	}
	for i := range ssh.HostKeyAlgorithms {
		a := &ssh.HostKeyAlgorithms[i]
		verdict := classify(subject.UseEndEntity, "Host key algorithm", a.Name, a.Primitives)
		f.Judge(sshreport.PartHostKeyAlgorithm, a.Name, verdict)
	}
	JudgeSymmetric(c, f, ssh.Encryption, ssh.MAC)
	for i := range ssh.HostKeys {
		k := &ssh.HostKeys[i]
		verdict := classify(subject.UseEndEntity, "Host key", certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve), certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
		f.Judge(sshreport.PartHostKey, k.SHA256Fingerprint, verdict)

		// An OpenSSH host certificate is signed by a certificate
		// authority's key, which clients trust directly, as a root.
		if cert := k.Certificate; cert != nil {
			verdict := classify(subject.UseCertificateAuthorityRoot, "Host certificate authority key",
				certinfo.KeyText(cert.SigningKeyAlgorithm, int(cert.SigningKeyBits), cert.SigningKeyCurve)+" "+cert.SigningKeySHA256,
				certinfo.KeyPrimitives(cert.SigningKeyAlgorithm, int(cert.SigningKeyBits), cert.SigningKeyCurve))
			f.Judge(sshreport.PartHostCAKey, cert.SigningKeySHA256, verdict)
		}
	}
}

// exchanges is a list of key exchange methods as subject.Fallback's functions
// take it.
func exchanges(methods []sshreport.AlgorithmReport) []subject.Exchange {
	list := make([]subject.Exchange, 0, len(methods))
	for _, method := range methods {
		list = append(list, subject.Exchange{Name: method.Name, Primitives: method.Primitives})
	}
	return list
}

// JudgeSymmetric classifies the ciphers and MACs of an SSH server or
// client, as "Encryption" and "Integrity" findings (the names IKE uses for
// the same things). A cipher's verdict depends on the MACs offered with it
// (see subject.CipherUse). Compression is not cryptography and is not
// classified.
func JudgeSymmetric(c subject.Classifier, f subject.Findings, encryption, macs []sshreport.AlgorithmReport) {
	offered := []judgement.Verdict{}
	for _, a := range macs {
		offered = append(offered, c.ClassifyAs(Name, "", a.Name, a.Primitives))
	}
	for _, list := range []struct {
		use        string
		category   string
		part       string
		algorithms []sshreport.AlgorithmReport
	}{
		{subject.CipherUse(offered), "Encryption", sshreport.PartEncryption, encryption},
		{"", "Integrity", sshreport.PartMAC, macs},
	} {
		for i := range list.algorithms {
			a := &list.algorithms[i]
			verdict := c.ClassifyAs(Name, list.use, a.Name, a.Primitives)
			f.Judge(list.part, a.Name, verdict)
			f.Note(list.category, a.Name, verdict)
		}
	}
}

// Summary works out the summary lines. SSH has no post-quantum host
// keys yet, but they are looked for all the same.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	ssh := report.SSH
	keys, hostKeys := count(report.Trust, ssh.KeyExchange, ssh.HostKeyAlgorithms)
	for _, cipher := range ssh.Encryption {
		keys.AddProtection(cipher.Primitives)
	}
	const label = "Host key"
	// The client's order decides (RFC 4253, section 7.1), so whatever place
	// the server gives post-quantum key exchange, who prefers it gets it.
	line := keyExchangeLine(keys, keys.IfAny(), len(ssh.KeyExchange), "no post-quantum key exchange")
	if len(ssh.KeyExchange) == 0 && slices.ContainsFunc(ssh.Problems, func(problem string) bool { return strings.HasPrefix(problem, sshreport.RefusedProblem) }) {
		line.Reason = "the server refused the connection: scan again in a few minutes"
	}
	return report.Trust.Summarise(line, label, subject.Proof(hostKeys))
}

// keyExchangeLine words the key exchange line for a server or a client that
// sent a list of so many methods, with none for one without post-quantum.
func keyExchangeLine(keys *subject.Tally, order subject.Fallback, listed int, none string) judgement.Line {
	switch {
	case keys.Any():
		return subject.KeyExchangeLine(keys, order)
	case listed == 0:
		return judgement.Line{State: judgement.Unknown, Reason: "no key exchange list was read"}
	}
	return judgement.Line{State: judgement.NoPQ, Reason: keys.Without(none)}
}

// Readiness answers for the key exchange list.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	return KeyExchangeAnswer(report.Trust, report.SSH.KeyExchange)
}

// count counts the key exchanges and the host key algorithms of a server or a
// client.
func count(trust judgement.Trust, keyExchange, hostKeyAlgorithms []sshreport.AlgorithmReport) (keys, hostKeys *subject.Tally) {
	keys, hostKeys = subject.CountKeyExchanges(trust), subject.CountSignatures(trust)
	for _, algorithm := range keyExchange {
		keys.Add(algorithm.Name, algorithm.Primitives)
	}
	for _, algorithm := range hostKeyAlgorithms {
		hostKeys.Add(algorithm.Name, algorithm.Primitives)
	}
	return keys, hostKeys
}

// KeyExchangeAnswer answers whether an SSH key exchange list has a
// post-quantum method (ML-KEM or sntrup761), for a server or a client.
func KeyExchangeAnswer(trust judgement.Trust, algorithms []sshreport.AlgorithmReport) subject.Answer {
	keys, _ := count(trust, algorithms, nil)
	switch {
	case keys.Any():
		return subject.Answer{Answer: hostreport.ReadyYes, Why: "offers " + keys.List()}
	case len(algorithms) == 0:
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "its key exchange list could not be read"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: keys.Without("no post-quantum key exchange (ML-KEM or sntrup761) offered")}
}

// Draw writes every section of the SSH report, with the findings that
// matter most first.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	ssh := report.SSH
	d.Gap()
	d.Table(0, [][]string{{"Server banner:", d.NoneIfEmpty(ssh.ServerBanner)}})
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, ssh.Problems)

	d.Section("KEY EXCHANGE", "")
	layout.SSHKeyExchange(d, ssh.KeyExchange, v)

	layout.SSHSymmetric(d, ssh.Encryption, ssh.MAC, ssh.Compression, v)

	d.Section("HOST KEY ALGORITHMS", "")
	layout.SSHHostKeyAlgorithms(d, ssh.HostKeyAlgorithms, v)

	d.Section("PROTOCOL FEATURES SIGNALLED", "")
	layout.SSHFeatures(d, ssh.ExtensionMarkers)

	d.Section("HOST KEYS", "")
	if len(ssh.HostKeys) == 0 {
		d.Note("(none found)")
	}
	for i, key := range ssh.HostKeys {
		d.Subheading(fmt.Sprintf("Host key %d", i+1))
		rows := [][]string{
			{"Type:", key.KeyType},
			{"Key:", certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve) + d.VerdictSuffix(v.Of(sshreport.PartHostKey, key.SHA256Fingerprint))},
			{"Fingerprint:", key.SHA256Fingerprint},
			{"Used for:", strings.Join(key.UsedFor, ", ")},
		}
		if key.Certificate != nil {
			c := key.Certificate
			rows = append(rows,
				[]string{"Certificate ID:", c.KeyID},
				[]string{"Certificate serial:", fmt.Sprint(c.Serial)},
				[]string{"Valid for names:", d.NoneIfEmpty(strings.Join(c.ValidPrincipals, ", "))},
				[]string{"Valid:", c.ValidAfter + " to " + c.ValidBefore},
				[]string{"Signed by key:", certinfo.KeyText(c.SigningKeyAlgorithm, int(c.SigningKeyBits), c.SigningKeyCurve) + ", " + c.SigningKeySHA256 +
					d.VerdictSuffix(v.Of(sshreport.PartHostCAKey, c.SigningKeySHA256))},
			)
		}
		d.Table(4, rows)
	}

	d.Notes(ssh.Notes, v)
	d.Problems(ssh.Problems)
}

// AddToCBOM adds one protocol component for SSH, with its key exchange
// methods, host key algorithms, host keys, ciphers and MACs.
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	ssh := report.SSH
	var assets []subject.Asset
	for _, kex := range ssh.KeyExchange {
		assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
	}
	for _, a := range ssh.HostKeyAlgorithms {
		assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Signature, Primitives: a.Primitives})
	}
	for _, key := range ssh.HostKeys {
		k := subject.Key{
			Ref:       "key:" + key.SHA256Fingerprint,
			Name:      "SSH host key (" + strings.TrimSuffix(strings.TrimSuffix(key.KeyType, "-cert"), "-cert-v01@openssh.com") + ")",
			ID:        key.SHA256Fingerprint,
			Algorithm: key.Algorithm,
			Bits:      int(key.Bits),
			Curve:     key.Curve,
		}
		if c := key.Certificate; c != nil {
			k.Certificate = &subject.Certificate{
				Ref:        "certificate:" + key.SHA256Fingerprint,
				Name:       "SSH host certificate " + c.KeyID,
				Subject:    strings.Join(c.ValidPrincipals, ", "),
				Issuer:     "certificate authority key " + c.SigningKeySHA256,
				NotBefore:  c.ValidAfter,
				NotAfter:   c.ValidBefore,
				Format:     "OpenSSH",
				Properties: []subject.Property{{Name: "clavesight:certificate-authority-key", Value: certinfo.KeyAlgorithmName(c.SigningKeyAlgorithm, int(c.SigningKeyBits), c.SigningKeyCurve)}},
			}
		}
		assets = append(assets, k)
	}
	symmetric, symmetricProperties := SymmetricAssets(ssh.Encryption, ssh.MAC, ssh.Compression)
	assets = append(assets, symmetric...)

	properties := []subject.Property{{Name: "clavesight:server-banner", Value: ssh.ServerBanner}}
	for _, marker := range ssh.ExtensionMarkers {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-feature", Value: marker.Name + ": " + marker.Description})
	}
	properties = append(properties, symmetricProperties...)

	version := Version(ssh.ServerBanner)
	b.AddProtocol(subject.ProtocolComponent{
		Ref:        "protocol:SSH " + version,
		Name:       "SSH " + version,
		Kind:       "ssh",
		Version:    version,
		Properties: properties,
		Assets:     assets,
	})
	b.AddNotes(ssh.Notes, ssh.Problems)
}

// SymmetricAssets gives an algorithm for each SSH cipher and MAC of a
// server or client, and properties for the protocol component: the
// compression methods (not cryptography, so not algorithms) and any
// algorithm offered in one direction only. Their references name the kind
// ("algorithm:ssh-encryption:none"), as SSH uses the name "none" both for
// no cipher and for no MAC.
func SymmetricAssets(encryption, macs, compression []sshreport.AlgorithmReport) ([]subject.Asset, []subject.Property) {
	var assets []subject.Asset
	var properties []subject.Property
	for _, list := range []struct {
		kind       string
		role       subject.Role
		algorithms []sshreport.AlgorithmReport
	}{
		{"encryption", subject.Encryption, encryption},
		{"mac", subject.MAC, macs},
	} {
		for _, a := range list.algorithms {
			assets = append(assets, subject.Algorithm{
				Ref:  "algorithm:ssh-" + list.kind + ":" + a.Name,
				Name: a.Name, Role: list.role, Primitives: a.Primitives,
			})
			if a.Direction != "" {
				properties = append(properties, subject.Property{Name: "clavesight:ssh-" + list.kind + "-direction", Value: a.Name + ": " + a.Direction})
			}
		}
	}
	for _, a := range compression {
		value := a.Name + ": " + a.Description
		if a.Direction != "" {
			value += " (" + a.Direction + ")"
		}
		properties = append(properties, subject.Property{Name: "clavesight:ssh-compression", Value: value})
	}
	return assets, properties
}

// Version reads the protocol version from a banner such as
// "SSH-2.0-OpenSSH_10.0", giving "2.0".
func Version(banner string) string {
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) >= 2 && parts[0] == "SSH" && parts[1] != "" {
		return parts[1]
	}
	return "2.0"
}

// Incomplete is what the SSH scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.SSH == nil {
		return nil
	}
	return report.SSH.Incomplete
}
