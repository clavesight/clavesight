// Package cryptopolicy is the crypto policy subject (see package subject):
// Red Hat's system-wide crypto policy (RHEL 8 and later, Fedora and their
// relatives), set with update-crypto-policies. One policy controls OpenSSL,
// GnuTLS, NSS, OpenSSH, libssh and Java at once, so it decides which
// algorithms most of the system's libraries and programs allow.
//
// Everything about it is here: reading the policy's files (reader.go),
// putting it in the report's words (collect.go), judging it, the CRYPTO
// POLICY section of the report and its CBOM components (this file). Other
// parts of the scan read the finished part of the report (the readiness of
// the libraries, which they judge by what the policy allows).
package cryptopolicy

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "crypto-policy"

// The policy's names for the rules the algorithms are judged by (the test
// checks they still match the policy's constants).
const (
	policyTLS = "tls"
	policySSH = "ssh"
)

// Subject is the crypto policy as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Described = Subject{}
	_ subject.Showing   = Subject{}
)

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Crypto policy "}}
}

// ReadinessProtocol is empty: the policy gives no readiness part of its own.
// What it allows is used by the libraries' parts and the OpenSSH server's.
func (Subject) ReadinessProtocol() string { return "" }

func (Subject) Present(report *hostreport.Report) bool { return report.CryptoPolicy != nil }

// Readiness gives no parts.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// lists are the algorithm lists the policy gives, in the order the report
// shows them, with how each is judged and drawn.
func lists(c *hostreport.CryptoPolicy) []list {
	return []list{
		{"TLS versions (OpenSSL)", "allows TLS version", hostreport.PartPolicyTLSVersion, policyTLS, "", c.TLSVersions, "", false},
		{"TLS groups (OpenSSL)", "allows TLS group", hostreport.PartPolicyTLSGroup, policyTLS, subject.UseKeyExchange, c.TLSGroups, c.TLSGroupsNote, false},
		{"TLS signature schemes (OpenSSL)", "allows TLS signature scheme", hostreport.PartPolicyTLSScheme, policyTLS, subject.UseEndEntity, c.TLSSignatureSchemes, "", false},
		{"TLS groups (GnuTLS)", "allows GnuTLS group", hostreport.PartPolicyGnuTLSGroup, policyTLS, subject.UseKeyExchange, c.GnuTLSGroups, "", true},
		{"TLS groups (NSS)", "allows NSS group", hostreport.PartPolicyNSSGroup, policyTLS, subject.UseKeyExchange, c.NSSGroups, "", true},
		{"SSH server key exchange (OpenSSH)", "allows SSH server key exchange", hostreport.PartPolicySSHKex, policySSH, subject.UseKeyExchange, c.SSHServerKeyExchange, "", false},
		{"SSH client key exchange (OpenSSH)", "allows SSH client key exchange", hostreport.PartPolicySSHClientKex, policySSH, subject.UseKeyExchange, c.SSHClientKeyExchange, "", true},
		{"SSH key exchange (libssh)", "allows libssh key exchange", hostreport.PartPolicyLibsshKex, policySSH, subject.UseKeyExchange, c.LibsshKeyExchange, "", true},
		{"SSH server host key algorithms (OpenSSH)", "allows SSH server host key algorithm", hostreport.PartPolicySSHHostKey, policySSH, subject.UseEndEntity, c.SSHServerHostKeys, "", false},
	}
}

// list is one list of algorithms the policy gives.
type list struct {
	title      string // the heading of its table
	what       string // how a finding says it ("allows TLS group")
	part       string // where its verdicts are kept
	protocol   string // the policy's rules to judge it by
	use        string // what the algorithms are used for (see Classifier.ClassifyAs)
	algorithms []hostreport.Algorithm
	note       string // said instead of the table, if it is not empty
	optional   bool   // left out when empty: older releases have no file for it
}

// Judge classifies what the policy allows, as the network scan classifies
// the algorithms a server offers.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	policy := report.CryptoPolicy
	for _, l := range lists(policy) {
		for i := range l.algorithms {
			algorithm := &l.algorithms[i]
			verdict := c.ClassifyAs(l.protocol, l.use, algorithm.Name, algorithm.Primitives)
			f.Judge(l.part, algorithm.Name, verdict)
			f.NoteAbout("Crypto policy "+policy.Name, l.what+" "+algorithm.Name, verdict)
		}
	}
}

// Draw shows the system-wide crypto policy and every algorithm it allows,
// classified.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	policy := report.CryptoPolicy
	d.Heading("CRYPTO POLICY")
	d.Explain("The system-wide setting that decides which algorithms most of the system's libraries and programs allow.")
	d.Table(2, [][]string{
		{"Policy:", policy.Name + " (set with update-crypto-policies)"},
		{"Read from:", d.NoneIfEmpty(strings.Join(policy.Files, ", "))},
	})
	for _, l := range lists(policy) {
		// The lists for the other libraries appear only where the policy
		// has a file for them (older releases have none).
		if l.optional && len(l.algorithms) == 0 {
			continue
		}
		d.Subheading(l.title)
		if l.note != "" {
			d.NoteAt(4, sentence(l.note))
			continue
		}
		rows := [][]string{}
		for _, a := range l.algorithms {
			rows = append(rows, []string{a.Name, d.VerdictCell(v.Of(l.part, a.Name))})
		}
		d.NamedTable(4, []string{"NAME", d.VerdictColumn()}, rows)
	}
}

// sentence makes a short explanation into a sentence for a note: a capital
// first letter and a full stop.
func sentence(words string) string {
	if words == "" {
		return ""
	}
	words = strings.ToUpper(words[:1]) + words[1:]
	if !strings.HasSuffix(words, ".") {
		words += "."
	}
	return words
}

// MachineProperties names the policy on the machine's CBOM component.
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	return []subject.Property{{Name: "clavesight:crypto-policy", Value: report.CryptoPolicy.Name}}
}

// AddToCBOM adds what the policy allows, as protocol components pointing at
// algorithm components: one for each TLS version, and one for the OpenSSH
// server.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	policy := report.CryptoPolicy
	allowedBy := " (allowed by crypto policy " + policy.Name + ")"
	source := []subject.Property{{Name: "clavesight:source", Value: "crypto policy " + policy.Name + ": " + strings.Join(policy.Files, ", ")}}

	tlsAssets := []subject.Asset{}
	for _, g := range policy.TLSGroups {
		tlsAssets = append(tlsAssets, subject.Algorithm{Name: g.Name, Role: subject.KeyExchange, Primitives: g.Primitives})
	}
	for _, s := range policy.TLSSignatureSchemes {
		tlsAssets = append(tlsAssets, subject.Algorithm{Name: s.Name, Role: subject.Signature, Primitives: s.Primitives})
	}
	for _, version := range policy.TLSVersions {
		properties := append([]subject.Property{}, source...)
		if policy.TLSGroupsNote != "" {
			properties = append(properties, subject.Property{Name: "clavesight:note", Value: "groups " + policy.TLSGroupsNote})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref: "protocol:crypto-policy:" + version.Name, Name: version.Name + allowedBy,
			Kind: "tls", Version: strings.TrimPrefix(version.Name, "TLS "),
			Assets: tlsAssets, Properties: properties,
		})
	}

	sshAssets := []subject.Asset{}
	for _, kex := range policy.SSHServerKeyExchange {
		sshAssets = append(sshAssets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
	}
	for _, key := range policy.SSHServerHostKeys {
		sshAssets = append(sshAssets, subject.Algorithm{Name: key.Name, Role: subject.Signature, Primitives: key.Primitives})
	}
	if len(sshAssets) > 0 {
		b.AddProtocol(subject.ProtocolComponent{
			Ref: "protocol:crypto-policy:SSH server", Name: "SSH server" + allowedBy,
			Kind: "ssh", Version: "2.0", Assets: sshAssets, Properties: source,
		})
	}
}
