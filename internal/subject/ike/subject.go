package ike

// This file makes IKE (the key exchange of IPsec VPNs) a subject (see
// package subject): everything about an IKE server except how a report is
// laid out is here. The scan itself is in scan.go. IKE clients that connect
// to listening mode are read by client.go; they are not a subject yet, but
// they share Assets with the server and the VPN settings.

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// Name is the subject's name: the key of its verdicts in the JSON, and
// the name a policy file gives its algorithm rules under.
const Name = "ike"

// Subject is IKE as a subject. It holds nothing: every method works on the
// report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Scannable = Subject{}
	_ subject.Ranked    = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.IKE != nil }

// The protocol: how an IKE server is found and scanned. It runs over UDP,
// which cannot be told apart by connecting, so a scan of port 500 or 4500
// is taken to be IKE. Port 4500 is NAT traversal.

func (Subject) Protocol() string { return "ike" }
func (Subject) Service(port string) string {
	if port == "4500" {
		return "IKE / IPsec VPN with NAT traversal (UDP)"
	}
	return "IKE / IPsec VPN (UDP)"
}
func (Subject) Ports() []string          { return nil }
func (Subject) UDPPorts() []string       { return []string{"500", "4500"} }
func (Subject) Greeting() string         { return "" }
func (Subject) AlgorithmNames() []string { return ikereport.AllAlgorithmNames() }

func (Subject) Scan(report *netreport.Server, target subject.ScanTarget) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout, NATTraversal: strings.HasSuffix(target.Address, ":4500")}
	report.IKE = s.Scan()
}

// BestFirst is the order the findings are listed in.
func (Subject) BestFirst() []string { return ikereport.BestFirst() }

// Judge classifies IKEv1 and every algorithm in the report.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	ike := report.IKE
	if ike.IKEv1Detected {
		verdict := c.Classify(Name, "IKEv1", ikereport.IKEv1Primitives)
		f.Judge(ikereport.PartIKEv1, ikereport.IKEv1Item, verdict)
		f.Note("IKE version", "IKEv1 ("+ike.IKEv1+")", verdict)
	}

	// The classical exchange is half of a hybrid only if one that is trusted
	// must go with it.
	hybrid := ike.RequiresPostQuantum() && count(report.Trust, ike.PostQuantumKeyExchange, ike.KeyExchange).Refused() == ""

	for _, list := range []struct {
		use        string
		category   string
		part       string
		algorithms []ikereport.AlgorithmReport
	}{
		{subject.KeyExchangeUse(hybrid), "Key exchange", ikereport.PartKeyExchange, ike.KeyExchange},
		{subject.UseKeyExchange, "Post-quantum key exchange", ikereport.PartPostQuantumKeyExchange, ike.PostQuantumKeyExchange},
		{cipherUse(c, ike.Integrity), "Encryption", ikereport.PartEncryption, ike.Encryption},
		{"", "PRF", ikereport.PartPRF, ike.PRF},
		{"", "Integrity", ikereport.PartIntegrity, ike.Integrity},
		{subject.UseEndEntity, "Signature hash", ikereport.PartSignatureHash, ike.SignatureHashes},
	} {
		for i := range list.algorithms {
			a := &list.algorithms[i]
			verdict := c.ClassifyAs(Name, list.use, a.Name, a.Primitives)
			f.Judge(list.part, a.Name, verdict)
			f.Note(list.category, a.Name, verdict)
		}
	}
}

// cipherUse gives the use to judge encryption algorithms under, from the
// integrity algorithms that can be chosen with them (subject.CipherUse).
func cipherUse(c subject.Classifier, integrity []ikereport.AlgorithmReport) string {
	verdicts := []judgement.Verdict{}
	for _, a := range integrity {
		verdicts = append(verdicts, c.ClassifyAs(Name, "", a.Name, a.Primitives))
	}
	return subject.CipherUse(verdicts)
}

// Summary works out the two summary lines. A server is "protected" only if
// it requires ML-KEM: one that merely accepts it, or still allows IKEv1,
// lets a client use a classical exchange. The scan does not look at what
// the server authenticates with, so the second line says it was not
// assessed.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	ike := report.IKE
	keys := count(report.Trust, ike.PostQuantumKeyExchange, ike.KeyExchange)
	accepted := keys.List()
	// What the server authenticates with is not looked at.
	summary := func(state, reason, status string) subject.Summary {
		return subject.Summary{Harvest: judgement.Line{State: state, Reason: reason}, Status: judgement.Line{State: status}, CertificateLabel: "Certificate", Certificate: judgement.Line{State: judgement.ProofNotChecked}}
	}
	state, reason := judgement.PartlyProtected, ""
	switch {
	case !keys.Any() && ike.IKEv2Supported:
		return summary(judgement.Exposed, keys.Without("IKEv2 accepts no post-quantum key exchange"), judgement.NotYet)
	case !keys.Any() && ike.IKEv1Detected:
		return summary(judgement.Exposed, "IKEv1 has no post-quantum key exchange", judgement.NotYet)
	case !keys.Any():
		return summary(judgement.Unknown, "no IKE answer", judgement.Unknown)
	case keys.Refused() != "":
		// Whether or not one is required, a client may choose the one that
		// is not trusted.
		reason = accepted + "; also accepted: " + keys.Refused()
	case ike.PostQuantumRequired == nil:
		reason = accepted + "; not known whether it is required"
	case !*ike.PostQuantumRequired:
		reason = accepted + "; optional, so a classical exchange alone is still accepted"
	case ike.IKEv1Detected:
		reason = accepted + " required by IKEv2, but IKEv1 is still accepted"
	default:
		state, reason = judgement.Protected, accepted+" required"
	}
	return summary(state, reason, judgement.NotAssessed)
}

// count counts the key exchanges in the lists given.
func count(trust judgement.Trust, lists ...[]ikereport.AlgorithmReport) *subject.Tally {
	keys := subject.CountKeyExchanges(trust)
	for _, list := range lists {
		for _, algorithm := range list {
			keys.Add(algorithm.Name, algorithm.Primitives)
		}
	}
	return keys
}

// Readiness answers from the key exchanges the server accepts.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	ike := report.IKE
	keys := count(report.Trust, ike.KeyExchange, ike.PostQuantumKeyExchange)
	switch {
	case keys.Any():
		return subject.Answer{Answer: hostreport.ReadyYes, Why: "IKEv2 accepts " + keys.List()}
	case ike.IKEv2Supported:
		return subject.Answer{Answer: hostreport.ReadyNo, Why: keys.Without("IKEv2 accepts no ML-KEM key exchange")}
	case ike.IKEv1Detected:
		return subject.Answer{Answer: hostreport.ReadyNo, Why: "only IKEv1, which has no post-quantum key exchange"}
	}
	return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "no IKE answer"}
}

// Draw writes every section of the IKE report, with the findings that
// matter most first.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	ike := report.IKE
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, ike.Problems)

	d.Section("PROTOCOL VERSIONS", "")
	ikev2 := d.YesNo(ike.IKEv2Supported)
	if ike.IKEv2Refused {
		ikev2 = "answered in IKEv2 but accepted nothing offered: IKEv2 may be switched off, or on with other algorithms"
	}
	d.Table(2, [][]string{
		{"IKEv2:", ikev2},
		{"IKEv1:", ike.IKEv1 + d.VerdictSuffix(v.Of(ikereport.PartIKEv1, ikereport.IKEv1Item))},
	})

	// The post-quantum exchange is listed first, as the best comes first
	// in the other reports.
	d.Section("KEY EXCHANGE", "")
	if acceptsMLKEM(ike) {
		required := "not determined"
		if ike.PostQuantumRequired != nil {
			required = d.YesNo(*ike.PostQuantumRequired)
		}
		d.Table(2, [][]string{{"ML-KEM required:", required}})
	}
	d.Subheading("Additional key exchange (post-quantum)")
	d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.PostQuantumKeyExchange, v, ikereport.PartPostQuantumKeyExchange))
	d.Subheading("First key exchange")
	d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.KeyExchange, v, ikereport.PartKeyExchange))
	layout.IKEAlgorithmSection(d, "ENCRYPTION", ike.Encryption, v, ikereport.PartEncryption)
	layout.IKEAlgorithmSection(d, "PRF (key derivation)", ike.PRF, v, ikereport.PartPRF)
	layout.IKEAlgorithmSection(d, "INTEGRITY (used with non-AEAD encryption)", ike.Integrity, v, ikereport.PartIntegrity)

	d.Section("AUTHENTICATION", "")
	certificates := "no"
	if ike.CertificateRequested {
		certificates = fmt.Sprintf("yes (%d certificate authorities named)", ike.CertificateAuthoritiesRequested)
	}
	d.Table(2, [][]string{{"Server asks for certificates:", certificates}})
	d.Subheading("Signature hash algorithms")
	d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.SignatureHashes, v, ikereport.PartSignatureHash))

	d.Section("SERVER'S CHOICE", "")
	if ike.ServerChoice == nil {
		d.Note("Not determined: the server did not accept the full offer (see PROBLEMS).")
	} else {
		c := ike.ServerChoice
		d.Table(2, [][]string{
			{"Encryption:", c.Encryption},
			{"PRF:", c.PRF},
			{"Integrity:", d.NoneIfEmpty(c.Integrity)},
			{"Key exchange:", c.KeyExchange},
		})
	}

	d.Section("FEATURES ANNOUNCED", "")
	if len(ike.Features) == 0 {
		d.Note("(none found)")
	}
	for _, feature := range ike.Features {
		d.Bullet(feature)
	}

	d.Notes(ike.Notes, v)
	d.Problems(ike.Problems)
}

// AddToCBOM adds a protocol component for IKEv2 (if supported), listing
// the accepted algorithms by transform type, and one for IKEv1 if
// detected.
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	ike := report.IKE
	if ike.IKEv2Supported {
		properties := []subject.Property{{Name: "clavesight:certificate-requested", Value: fmt.Sprint(ike.CertificateRequested)}}
		if c := ike.ServerChoice; c != nil {
			choice := fmt.Sprintf("encryption %s, PRF %s, key exchange %s", c.Encryption, c.PRF, c.KeyExchange)
			if c.Integrity != "" {
				choice += ", integrity " + c.Integrity
			}
			properties = append(properties, subject.Property{Name: "clavesight:server-choice", Value: choice})
		}
		if required := ike.PostQuantumRequired; required != nil {
			value := "no"
			if *required {
				value = "yes"
			}
			properties = append(properties, subject.Property{Name: "clavesight:post-quantum-required", Value: value})
		}
		for _, feature := range ike.Features {
			properties = append(properties, subject.Property{Name: "clavesight:ike-feature", Value: feature})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:        "protocol:IKEv2",
			Name:       "IKEv2",
			Kind:       "ike",
			Version:    "2",
			Properties: properties,
			IKEv2: &subject.IKETransforms{
				Encryption: ike.Encryption, PRF: ike.PRF, Integrity: ike.Integrity,
				KeyExchange: ike.KeyExchange, Additional: ike.PostQuantumKeyExchange,
			},
			Assets: Assets("signature-hash", subject.Hash, ike.SignatureHashes), // the protocol points at these
		})
	}
	if ike.IKEv1Detected {
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:IKEv1",
			Name:        "IKEv1",
			Description: ike.IKEv1,
			Kind:        "ike",
			Version:     "1",
		})
	}
	b.AddNotes(ike.Notes, ike.Problems)
}

// Assets gives an algorithm for each IKE algorithm of one transform type
// ("ke", "signature-hash" ...), with the number IKE gives it. The type is
// part of the reference, because the same name can appear under more than
// one type with a different number.
func Assets(kind string, role subject.Role, algorithms []ikereport.AlgorithmReport) []subject.Asset {
	var assets []subject.Asset
	for _, a := range algorithms {
		assets = append(assets, subject.Algorithm{
			Ref: "algorithm:ike-" + kind + ":" + a.Name, Name: a.Name, Role: role,
			Primitives: a.Primitives, ID: fmt.Sprint(a.ID),
		})
	}
	return assets
}

// Incomplete is what the IKE scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.IKE == nil {
		return nil
	}
	return report.IKE.Incomplete
}
