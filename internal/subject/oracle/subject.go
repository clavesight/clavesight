package oracle

// This file makes Oracle Net a subject (see package subject): everything
// about Oracle Net without TLS except how a report is laid out is here. The
// scan itself is in scan.go.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name: the key of its verdicts in the JSON.
const Name = "oracle"

// algorithmName is the name the Oracle Net result is classified under, and
// the name to use for it in a policy file's "algorithms" part.
const algorithmName = "Oracle Net without TLS"

// Subject is Oracle Net as a subject. It holds nothing: every method works
// on the report it is given.
type Subject struct{}

var (
	_ subject.Server    = Subject{}
	_ subject.Scannable = Subject{}
	_ subject.Scanning  = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.Oracle != nil }

// The protocol: how an Oracle Net listener is found and scanned.
//
// Oracle's TLS listener (TCPS) uses other ports, such as 2484; the TLS
// scanner handles it.

func (Subject) Protocol() string         { return "oracle" }
func (Subject) Service(string) string    { return "Oracle Database (Oracle Net, no TLS)" }
func (Subject) UDPPorts() []string       { return nil }
func (Subject) Ports() []string          { return []string{"1521"} }
func (Subject) Greeting() string         { return "" }
func (Subject) AlgorithmNames() []string { return []string{algorithmName} }

func (Subject) Scan(report *netreport.Server, target subject.ScanTarget) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.Oracle = s.Scan()
}

// Judge classifies the port's encryption, which is Native Network
// Encryption or none: the one thing to classify, if a listener was found.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	if !report.Oracle.ListenerDetected {
		return
	}
	verdict := c.Classify(Subject{}.Protocol(), algorithmName, report.Oracle.Primitives)
	f.Judge(oraclereport.PartOracleNet, oraclereport.ItemOracleNet, verdict)
	f.Note("Encryption", algorithmName, verdict)
}

// Summary says that Oracle Net has no post-quantum key exchange, once a
// listener has been found.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	if !report.Oracle.ListenerDetected {
		return judgement.UnknownSummary("no Oracle Net server answered")
	}
	return report.Trust.Summarise(judgement.Line{State: judgement.NoPQ, Reason: "Oracle Net has no post-quantum key exchange"}, "", judgement.Line{})
}

// Readiness: Oracle Net without TLS has no post-quantum key exchange.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	if !report.Oracle.ListenerDetected {
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "no Oracle Net server answered"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: "Oracle Net without TLS has no post-quantum key exchange"}
}

// Draw writes the Oracle Net report: the summary lines, the section about
// the listener, then the notes and problems.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	oracle := report.Oracle
	d.Summary(Subject{}.Summary(report))
	d.Findings(v, oracle.Problems)

	d.Section("ORACLE NET LISTENER", "This section shows what the Oracle Net listener on this port said, and what protects connections to it.")
	rows := [][]string{
		{"Listener found:", d.YesNo(oracle.ListenerDetected)},
		{"Listener reply:", oracle.ListenerReply},
	}
	if oracle.ListenerVersion != "" {
		rows = append(rows, []string{"Listener version:", oracle.ListenerVersion})
	}
	if oracle.ListenerDetected {
		rows = append(rows, []string{"Encryption:", oracle.Encryption + d.VerdictSuffix(v.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet))})
	}
	d.Table(2, rows)

	d.Notes(oracle.Notes, v)
	d.Problems(oracle.Problems)
}

// AddToCBOM adds a protocol component for Oracle Net without TLS, if a
// listener was found, pointing at the classic Diffie-Hellman key exchange
// that Native Network Encryption uses. That gives the inventory a key
// exchange with post-quantum level 0, which is the point of reporting it.
// The CBOM has no protocol type for Oracle Net, so it is "other".
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	oracle := report.Oracle
	if oracle.ListenerDetected {
		properties := []subject.Property{{Name: "clavesight:listener-reply", Value: oracle.ListenerReply}}
		if oracle.ListenerVersion != "" {
			properties = append(properties, subject.Property{Name: "clavesight:listener-version", Value: oracle.ListenerVersion})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:oracle-net",
			Name:        "Oracle Net (no TLS)",
			Description: oracle.Encryption,
			Kind:        "other",
			Properties:  properties,
			Assets: []subject.Asset{subject.Algorithm{
				Ref:        "algorithm:oracle-nne-dh",
				Name:       "Diffie-Hellman (Oracle Native Network Encryption, unauthenticated)",
				Role:       subject.KeyExchange,
				Primitives: oracle.Primitives,
			}},
		})
	}
	b.AddNotes(oracle.Notes, oracle.Problems)
}

// Incomplete is what the Oracle Net scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.Oracle == nil {
		return nil
	}
	return report.Oracle.Incomplete
}
