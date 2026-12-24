package pptp

// This file makes PPTP a subject (see package subject): everything about
// PPTP except how a report is laid out is here. The scan itself is in
// scan.go.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name: the key of its verdicts in the JSON.
const Name = "pptp"

// algorithmName is the name the PPTP result is classified under, and the
// name to use for it in a policy file's "algorithms" part.
const algorithmName = "PPTP"

// Subject is PPTP as a subject. It holds nothing: every method works on
// the report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Scannable = Subject{}
	_ subject.Scanning  = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.PPTP != nil }

// The protocol: how a PPTP server is found and scanned.

func (Subject) Protocol() string         { return "pptp" }
func (Subject) Service(string) string    { return "PPTP VPN" }
func (Subject) UDPPorts() []string       { return nil }
func (Subject) Ports() []string          { return []string{"1723"} }
func (Subject) Greeting() string         { return "" }
func (Subject) AlgorithmNames() []string { return []string{algorithmName} }

func (Subject) Scan(report *netreport.Server, target subject.ScanTarget) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.PPTP = s.Scan()
}

// Judge classifies PPTP itself, the one thing to classify, if a server was
// found.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	if !report.PPTP.ServerDetected {
		return
	}
	verdict := c.Classify(Subject{}.Protocol(), algorithmName, report.PPTP.Primitives)
	f.Judge(pptpreport.PartPPTP, pptpreport.ItemPPTP, verdict)
	f.Note("VPN protocol", algorithmName, verdict)
}

// Summary says that PPTP has no post-quantum key exchange, once a server
// has been found.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	if !report.PPTP.ServerDetected {
		return judgement.UnknownSummary("no PPTP server answered")
	}
	return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: "PPTP has no post-quantum key exchange"}, "", judgement.Line{})
}

// Readiness: PPTP has no post-quantum key exchange at all.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	if !report.PPTP.ServerDetected {
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "no PPTP server answered"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: "PPTP has no post-quantum key exchange"}
}

// Draw writes the PPTP report: the summary lines, the section about the
// server, then the notes and problems.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	pptp := report.PPTP
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, pptp.Problems)

	d.Section("PPTP VPN SERVER", "What the PPTP server said about itself, and what protects connections to it.")
	rows := [][]string{
		{"Server found:", d.YesNo(pptp.ServerDetected)},
		{"Server reply:", pptp.ServerReply},
	}
	if pptp.ServerDetected {
		rows = append(rows,
			[]string{"Protocol version:", pptp.ProtocolVersion},
			[]string{"Host name:", d.NoneIfEmpty(pptp.HostName)},
			[]string{"Vendor:", d.NoneIfEmpty(pptp.Vendor)},
			[]string{"Firmware revision:", d.NoneIfEmpty(pptp.FirmwareRevision)},
			[]string{"Security:", pptp.Security + d.VerdictSuffix(v.Of(pptpreport.PartPPTP, pptpreport.ItemPPTP))})
	}
	d.Table(2, rows)

	d.Notes(pptp.Notes, v)
	d.Problems(pptp.Problems)
}

// AddToCBOM adds a protocol component for PPTP, if a server was found.
// PPTP has no public-key algorithms, so the component points at nothing;
// it is there so the inventory lists the server. The CBOM has no protocol
// type for PPTP, so it is "other".
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	pptp := report.PPTP
	if pptp.ServerDetected {
		properties := []subject.Property{{Name: "clavesight:server-reply", Value: pptp.ServerReply}}
		for _, detail := range []struct{ name, value string }{
			{"clavesight:host-name", pptp.HostName},
			{"clavesight:vendor", pptp.Vendor},
			{"clavesight:firmware-revision", pptp.FirmwareRevision},
		} {
			if detail.value != "" {
				properties = append(properties, subject.Property{Name: detail.name, Value: detail.value})
			}
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:pptp",
			Name:        "PPTP",
			Description: pptp.Security,
			Kind:        "other",
			Version:     pptp.ProtocolVersion,
			Properties:  properties,
		})
	}
	b.AddNotes(pptp.Notes, pptp.Problems)
}

// Incomplete is what the PPTP scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.PPTP == nil {
		return nil
	}
	return report.PPTP.Incomplete
}
