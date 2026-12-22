package ssh

// This file makes SSH a subject for clients (see subject.Client): an SSH
// client that connects in listening mode. Reading what the client sends is
// in client.go. It shares its judging, drawing and CBOM pieces with the
// server (JudgeSymmetric, SymmetricAssets, KeyExchangeAnswer, layout).

import (
	"bufio"
	"io"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// ClientSubject is an SSH client as a subject. It holds nothing.
type ClientSubject struct{}

var (
	_ subject.Client         = ClientSubject{}
	_ subject.Ranked         = ClientSubject{}
	_ subject.StreamListener = ClientSubject{}
)

func (ClientSubject) Name() string { return Name }

// ClientStart: an SSH client usually sends its banner at once
// (subject.StreamListener).
func (ClientSubject) ClientStart() (start, detected string) {
	return "SSH-", "detected from the client's banner (SSH)"
}

// SilentReason: some SSH clients, such as PuTTY, wait for the server's
// banner first.
func (ClientSubject) SilentReason() string {
	return "the client sent nothing at first, as SSH clients that wait for the server's banner do; use `--protocol` for other clients that wait for a greeting (smtp, imap, pop3, ftp, mysql)"
}

// ReadClient reads what the client offers (client.go).
func (ClientSubject) ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer) {
	report.SSH = ScanClient(in, out)
	report.Introduced = report.SSH.ClientBanner
}

func (ClientSubject) Present(report *netreport.Client) bool { return report.SSH != nil }

// BestFirst is the order the findings are listed in.
func (ClientSubject) BestFirst() []string { return sshreport.BestFirst() }

// Judge classifies everything the client offered.
func (ClientSubject) Judge(report *netreport.Client, c subject.Classifier, f subject.Findings) {
	ssh := report.SSH
	for i := range ssh.KeyExchange {
		a := &ssh.KeyExchange[i]
		verdict := c.ClassifyAs(Name, subject.UseKeyExchange, a.Name, a.Primitives)
		f.Judge(sshreport.PartKeyExchange, a.Name, verdict)
		f.Note("Key exchange", a.Name, verdict)
	}
	for i := range ssh.HostKeyAlgorithms {
		a := &ssh.HostKeyAlgorithms[i]
		verdict := c.ClassifyAs(Name, subject.UseEndEntity, a.Name, a.Primitives)
		f.Judge(sshreport.PartHostKeyAlgorithm, a.Name, verdict)
		f.Note("Host key algorithm", a.Name, verdict)
	}
	JudgeSymmetric(c, f, ssh.Encryption, ssh.MAC)
}

// Summary works out the two summary lines for an SSH client.
func (ClientSubject) Summary(report *netreport.Client) subject.Summary {
	ssh := report.SSH
	names, classicalAccepted := []string{}, false
	for _, kex := range ssh.KeyExchange {
		if catalogue.HasKEM(kex.Primitives) {
			names = append(names, kex.Name)
		} else {
			classicalAccepted = true
		}
	}
	post, classicalSig := false, false
	for _, algorithm := range ssh.HostKeyAlgorithms {
		if catalogue.HasSignature(algorithm.Primitives) {
			post = true
		} else {
			classicalSig = true
		}
	}
	const label = "Host keys accepted"
	without := func(state, reason, status string) subject.Summary {
		return subject.Summary{Harvest: judgement.Line{State: state, Reason: reason}, Status: judgement.Line{State: status}, CertificateLabel: label, Certificate: subject.Proof(post, classicalSig)}
	}
	if len(names) == 0 {
		if len(ssh.KeyExchange) == 0 {
			return without(judgement.Unknown, "no key exchange list was read", judgement.Unknown)
		}
		return without(judgement.Exposed, "no post-quantum key exchange offered", judgement.NotYet)
	}
	return subject.Decide(names, classicalAccepted, post, classicalSig, label)
}

// Readiness answers from the key exchange list the client offered, and
// names the client by its banner.
func (ClientSubject) Readiness(report *netreport.Client) subject.Answer {
	answer := KeyExchangeAnswer(report.SSH.KeyExchange)
	answer.Service = "SSH " + strings.TrimPrefix(report.SSH.ClientBanner, "SSH-2.0-")
	return answer
}

// Draw writes every section of an SSH client report, in the same order and
// under the same names as an SSH server report.
func (s ClientSubject) Draw(report *netreport.Client, v *judgement.Report, d subject.Drawing) {
	ssh := report.SSH
	d.Gap()
	d.Table(0, [][]string{{"Client banner:", d.NoneIfEmpty(ssh.ClientBanner)}})
	d.Summary(s.Summary(report))
	d.Findings(v, ssh.Problems)

	d.Section("KEY EXCHANGE", "")
	d.Note("In the client's order of preference.")
	layout.SSHKeyExchange(d, ssh.KeyExchange, v)

	layout.SSHSymmetric(d, ssh.Encryption, ssh.MAC, ssh.Compression, v)

	d.Section("HOST KEY ALGORITHMS", "")
	d.Note("The kinds of host key the client accepts, in its order of preference.")
	layout.SSHHostKeyAlgorithms(d, ssh.HostKeyAlgorithms, v)

	d.Section("PROTOCOL FEATURES SIGNALLED", "")
	layout.SSHFeatures(d, ssh.ExtensionMarkers)

	d.Notes(ssh.Notes, v)
	d.Problems(ssh.Problems)
}

// AddToCBOM adds one protocol component for SSH, pointing at the key
// exchange methods and host key algorithms the client offered.
func (ClientSubject) AddToCBOM(report *netreport.Client, b subject.CBOM) {
	ssh := report.SSH
	description := "SSH client"
	if ssh.ClientBanner != "" {
		description += " " + ssh.ClientBanner
	}
	b.DescribeClient(description, nil)

	var assets []subject.Asset
	for _, kex := range ssh.KeyExchange {
		assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
	}
	for _, a := range ssh.HostKeyAlgorithms {
		assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Signature, Primitives: a.Primitives})
	}
	symmetric, symmetricProperties := SymmetricAssets(ssh.Encryption, ssh.MAC, ssh.Compression)

	properties := []subject.Property{{Name: "clavesight:role", Value: "client"}, {Name: "clavesight:client-banner", Value: ssh.ClientBanner}}
	for _, marker := range ssh.ExtensionMarkers {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-feature", Value: marker.Name + ": " + marker.Description})
	}
	properties = append(properties, symmetricProperties...)

	version := Version(ssh.ClientBanner)
	b.AddProtocol(subject.ProtocolComponent{
		Ref:        "protocol:SSH " + version,
		Name:       "SSH " + version + " (offered by the client)",
		Kind:       "ssh",
		Version:    version,
		Properties: properties,
		Assets:     append(assets, symmetric...),
	})
	b.AddNotes(ssh.Notes, ssh.Problems)
}

// Problems is what went wrong reading the client's offer.
func (ClientSubject) Problems(report *netreport.Client) []string {
	if report.SSH == nil {
		return nil
	}
	return report.SSH.Problems
}
