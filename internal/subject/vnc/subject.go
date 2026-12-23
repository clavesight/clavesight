package vnc

// This file makes VNC a subject (see package subject): everything about VNC
// except how a report is laid out is here. The scan itself is in scan.go.
//
// A VNC server's report has two parts: the VNC one (its security types) and,
// if it offers TLS (VeNCrypt), a TLS one, which the TLS subject knows how to
// judge, summarise and draw. The two are one server, so VNC draws and adds
// the TLS part inside its own sections, and the TLS subject steps aside
// (see subject.Embedding).

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
	"github.com/clavesight/clavesight/internal/subject/tls"
)

// Name is the subject's name: the key of its verdicts in the JSON, and the
// protocol's name in a policy file and with --protocol.
const Name = "vnc"

// Subject is VNC as a subject. It holds nothing: every method works on the
// report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Embedding = Subject{}
	_ subject.Scannable = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.VNC != nil }

// Embeds: the TLS report is drawn and added to the CBOM inside VNC's own.
func (Subject) Embeds() []string { return []string{tls.Name} }

// The protocol: how a VNC server is found and scanned.

func (Subject) Protocol() string         { return Name }
func (Subject) Service(string) string    { return "VNC remote desktop" }
func (Subject) UDPPorts() []string       { return nil }
func (Subject) Greeting() string         { return "RFB " }
func (Subject) AlgorithmNames() []string { return vncreport.AllAlgorithmNames() }

// Ports are the usual VNC ports (5900 plus the display number). Some VNC
// servers (x11vnc) wait before greeting, in case the client is a web
// browser, so a silent server on one of them is taken to be VNC.
func (Subject) Ports() []string {
	return []string{"5900", "5901", "5902", "5903", "5904", "5905", "5906", "5907", "5908", "5909"}
}

func (Subject) Scan(report *netreport.Server, target subject.ScanTarget) {
	s := &Scanner{Address: target.Address, Via: target.Via, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout}
	report.VNC, report.TLS = s.Scan()
}

// Judge classifies each security type. A type with no building blocks
// (VeNCrypt with a certificate) is judged by the TLS scan, which the TLS
// subject judges.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	for i := range report.VNC.SecurityTypes {
		t := &report.VNC.SecurityTypes[i]
		if len(t.Primitives) == 0 {
			continue
		}
		verdict := c.ClassifyAs(Name, subject.UseEndEntity, t.Name, t.Primitives)
		f.Judge(vncreport.PartSecurityType, t.Name, verdict)
		f.Note("Security type", t.Name, verdict)
	}
}

// usesScannedTLS says whether a VNC security type is protected by the TLS
// the scan examined: VeNCrypt itself (a wrapper around its subtypes) and
// its subtypes with a certificate (260 to 262). The VeNCrypt markers 116
// and 117 of UltraVNC are not ways in at all.
func usesScannedTLS(t vncreport.TypeReport) bool {
	return (!t.Subtype && t.ID == 19) || (t.Subtype && t.ID >= 260 && t.ID <= 262)
}

// subtypesProblem starts the problem recorded when a server has VeNCrypt but
// its subtypes could not be listed. tlsNotRead looks for it.
const subtypesProblem = "could not list the VeNCrypt subtypes"

// tlsNotRead is why nothing is known of the TLS a server offers, or "" if the
// scan read it or there is none to read. That TLS may have post-quantum key
// exchange, so the answer is then "unknown", not "no". The summary and the
// readiness answer both ask here, so they cannot disagree.
//
// Anonymous TLS is not examined either, but its answer is known: TLS 1.3,
// which ML-KEM needs, has no anonymous form.
func tlsNotRead(report *netreport.Server) string {
	switch {
	case report.TLS != nil:
		return ""
	case slices.ContainsFunc(report.VNC.SecurityTypes, func(t vncreport.TypeReport) bool { return t.Subtype && usesScannedTLS(t) }):
		return "it offers TLS, but the TLS handshake failed"
	case slices.ContainsFunc(report.VNC.Problems, func(problem string) bool { return strings.HasPrefix(problem, subtypesProblem) }):
		return "it offers VeNCrypt, but its types could not be listed"
	}
	return ""
}

// Summary works out the summary lines. Only the security types that
// use TLS with a certificate (VeNCrypt's X509 types) go through the TLS the
// scan examined. Every other type is another way in: a classical one (RSA-AES,
// anonymous TLS), or one with no encryption (none, or a password only). A server with no TLS at all is
// "No PQ".
func (Subject) Summary(report *netreport.Server) subject.Summary {
	if len(report.VNC.SecurityTypes) == 0 {
		return judgement.UnknownSummary("no security types were read")
	}
	if why := tlsNotRead(report); why != "" {
		return judgement.UnknownSummary(why)
	}
	if report.TLS == nil {
		return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: "no post-quantum key exchange"}, "", judgement.Line{})
	}
	others := [][]string{}
	for _, t := range otherWays(report.VNC.SecurityTypes) {
		others = append(others, t.Primitives)
	}
	return tlsanswer.SummariseWith(report.Trust, report.TLS, others)
}

// otherWays gives the security types that are a way in without the TLS the
// scan examined. The summary and the readiness answer both use it, so they
// cannot disagree.
func otherWays(types []vncreport.TypeReport) []vncreport.TypeReport {
	others := []vncreport.TypeReport{}
	for _, t := range types {
		marker := !t.Subtype && (t.ID == 116 || t.ID == 117)
		if !usesScannedTLS(t) && !marker {
			others = append(others, t)
		}
	}
	return others
}

// Readiness answers for a VNC server. Only its TLS types can use
// post-quantum key exchange, and a client may choose another type.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	types := report.VNC.SecurityTypes
	if len(types) == 0 {
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "its security types could not be listed"}
	}
	if why := tlsNotRead(report); why != "" {
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: why}
	}
	if report.TLS == nil {
		return subject.Answer{Answer: hostreport.ReadyNo, Why: "no VNC security type offered has post-quantum key exchange"}
	}
	answered := tlsanswer.Answer(report.Trust, report.TLS)
	others := []string{}
	for _, t := range otherWays(types) {
		others = append(others, t.Name)
	}
	if answered.Answer == hostreport.ReadyYes && len(others) > 0 {
		return subject.Answer{Answer: hostreport.ReadyPartly, Why: answered.Why + ", but also offers without it: " + strings.Join(others, ", ")}
	}
	return answered
}

// Draw writes a VNC server's report: one set of summary lines and findings
// covering its security types and its TLS (if it offers TLS), then the
// security types, then the TLS sections.
func (s Subject) Draw(report *netreport.Server, v *judgement.Report, all subject.Verdicts, d subject.Drawing) {
	vnc, tlsReport := report.VNC, report.TLS
	tlsVerdicts := all.Of(tls.Name)
	layout.TLSIdentity(d, tlsReport, [][]string{{"VNC protocol version:", "RFB " + vnc.ProtocolVersion}})
	d.Summary(s.Summary(report))

	// The VNC and TLS findings, notes and problems together. The notes of
	// each part come with the policy's own for it.
	merged := &judgement.Report{Compliant: v.Compliant, NonCompliant: v.NonCompliant, NotCovered: v.NotCovered, NotJudged: v.NotJudged}
	notes := append(append([]string{}, vnc.Notes...), v.Notes...)
	problems := vnc.Problems
	if tlsReport != nil {
		merged.Compliant = append(append([]string{}, v.Compliant...), tlsVerdicts.Compliant...)
		merged.NonCompliant = append(append([]string{}, v.NonCompliant...), tlsVerdicts.NonCompliant...)
		merged.NotCovered = append(append([]string{}, v.NotCovered...), tlsVerdicts.NotCovered...)
		merged.NotJudged = append(append([]string{}, v.NotJudged...), tlsVerdicts.NotJudged...)
		notes = append(append(notes, tlsReport.Notes...), tlsVerdicts.Notes...)
		problems = append(append([]string{}, problems...), tlsReport.Problems...)
	}
	d.Findings(merged, problems)

	d.Section("SECURITY TYPES", "")
	rows := [][]string{}
	for _, t := range vnc.SecurityTypes {
		size := ""
		if t.KeyBits > 0 {
			size = itoa(int(t.KeyBits)) + " bits"
		}
		// VeNCrypt and its certificate subtypes (260 to 262) are judged by
		// the TLS scan; anything else without a verdict is not assessed.
		verdict := d.NotAssessed("")
		if usesScannedTLS(t) && tlsReport == nil {
			verdict = d.NotAssessed("its TLS was not read")
		} else if usesScannedTLS(t) {
			verdict = "see the TLS sections below"
		}
		if judged := v.Of(vncreport.PartSecurityType, t.Name); judged.Classification != "" {
			verdict = d.VerdictCell(judged)
		}
		rows = append(rows, []string{t.Name, size, verdict})
	}
	d.NamedTable(2, []string{"NAME", "KEY SIZE", d.VerdictColumn()}, rows)

	if tlsReport != nil {
		layout.TLSDetails(d, tlsReport, tlsVerdicts)
	}
	d.Notes(notes, nil)
	d.Problems(problems)
}

// AddToCBOM adds a protocol component for VNC, which lists the security
// types as properties and points at the RSA keys and Diffie-Hellman groups
// the server revealed, then the components of its TLS report, if it has
// one.
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	vnc := report.VNC
	if len(vnc.SecurityTypes) > 0 {
		assets := []subject.Asset{}
		properties := []subject.Property{}
		for _, t := range vnc.SecurityTypes {
			properties = append(properties, subject.Property{Name: "clavesight:vnc-security-type", Value: t.Name})
			if t.KeyBits == 0 {
				continue
			}
			name := "RSA-" + itoa(int(t.KeyBits)) + " (VNC " + t.Name + ")"
			if t.Name == "Apple Diffie-Hellman" {
				name = "Diffie-Hellman " + itoa(int(t.KeyBits)) + " bits (VNC)"
			}
			assets = append(assets, subject.Algorithm{Ref: "algorithm:vnc:" + name, Name: name, Role: subject.KeyExchange, Primitives: t.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:        "protocol:VNC",
			Name:       "VNC (RFB " + vnc.ProtocolVersion + ")",
			Kind:       "other",
			Properties: properties,
			Assets:     assets,
		})
	}
	b.AddNotes(vnc.Notes, vnc.Problems)
	if report.TLS != nil {
		b.AddTLS(report.TLS, subject.TLSMode{})
		b.AddNotes(report.TLS.Notes, report.TLS.Problems)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// Incomplete is what the VNC scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.VNC == nil {
		return nil
	}
	return report.VNC.Incomplete
}
