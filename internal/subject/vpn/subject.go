// Package vpn is the VPN subject (see package subject): what the machine's
// own IPsec (strongSwan, Libreswan) and WireGuard software and settings
// allow, and whether each connection would keep recorded traffic secret from
// a quantum computer.
//
// Everything about it is here: finding the software (software.go), reading
// the settings (vpnconfig/ and collect.go), judging them, the readiness
// answer, the CONNECTIONS section of the report and its CBOM components
// (this file).
package vpn

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/ike"
	"github.com/clavesight/clavesight/internal/subject/layout"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// Name is the subject's name.
const Name = "vpn"

// readinessProtocol is what the machine's summary calls these parts.
const readinessProtocol = hostreport.AnswerVPN

// Subject is the VPN settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
	_ subject.Pathed  = Subject{}
	_ subject.Showing = Subject{}

	_ subject.Answering = Subject{}
)

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Contains: []string{" allows strongSwan key exchange: ", " allows Libreswan key exchange: ", " uses WireGuard key exchange: "}}
}

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			paths = append(paths, c.File)
		}
		for _, t := range report.VPN.WireGuard {
			paths = append(paths, t.File)
		}
		paths = append(paths, report.VPN.NotRead...)
	}
	return paths
}

// ReadinessAnswer describes the answer the parts make up. It is worked out
// with the stacks' (see Stacks), but shown among the machine's own answers.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: readinessProtocol, Label: "VPN", HarvestNow: true}
}

func (Subject) Present(report *hostreport.Report) bool { return report.VPN != nil }

// Collect finds the IPsec software and reads the settings. It needs the
// FIPS mode and the packages, so it runs after both are in the report.
func (Subject) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	collectSoftware(report, root)
	collectVPN(report, root)
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// AnswerEntries gives each connection and tunnel its post-quantum answer
// (subject.Answering).
func (Subject) AnswerEntries(report *hostreport.Report) {
	if report.VPN == nil {
		return
	}
	libreswan, _ := packageVersion(report, libreswanSoftware.pkg)
	for i := range report.VPN.IPsec {
		answerIPsec(report.Trust, &report.VPN.IPsec[i], report.FIPSMode.IsYes(), libreswan)
	}
	for i := range report.VPN.WireGuard {
		answerWireGuard(&report.VPN.WireGuard[i])
	}
}

// Stacks gives the software found, each with whether it can do ML-KEM, and
// a part for each connection and tunnel, and each file that could not be
// read. The software is asked for whether or not any settings were found.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := softwareParts(report)
	if report.VPN != nil {
		parts = append(parts, subject.Settings(vpnParts(report.VPN))...)
	}
	return parts
}

// Judge classifies what the VPN settings allow: IPsec key exchanges by the
// IKE rules, and WireGuard's X25519.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, connection := range report.VPN.IPsec {
		// If ML-KEM is asked for first, the classical exchanges are only for a
		// peer without it, or, if it is required, half of a hybrid.
		fallback, use := subject.NotFallback, subject.UseKeyExchange
		if requiresTrusted(report.Trust, &connection) {
			use = subject.UseHybridClassical
		} else if connection.PostQuantum == hostreport.ReadyYes {
			fallback = subject.IsFallback
		}
		for i := range connection.KeyExchange {
			algorithm := &connection.KeyExchange[i]
			verdict := fallback.Classify(c, subject.ProtocolIKE, use, algorithm.Name, algorithm.Primitives)
			f.Judge(vpnreport.PartVPNKex, algorithm.Name, verdict)
			f.Note(connection.ProposalsSetIn+" allows "+connection.Software+" key exchange", algorithm.Name, verdict)
		}
	}
	for _, tunnel := range report.VPN.WireGuard {
		for i := range tunnel.KeyExchange {
			algorithm := &tunnel.KeyExchange[i]
			verdict := c.ClassifyAs(subject.ProtocolIKE, subject.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			f.Judge(vpnreport.PartWireGuardKex, algorithm.Name, verdict)
			f.Note(tunnel.File+" uses WireGuard key exchange", algorithm.Name, verdict)
		}
	}
}

// Draw lists the IPsec connections and WireGuard tunnels found in the
// machine's VPN settings, and whether each protects recorded traffic.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d subject.Drawing) {
	vpn := report.VPN
	d.Heading("CONNECTIONS")
	d.Explain("These VPN connections are set up on this machine (strongSwan, Libreswan, WireGuard). The table shows whether each would keep recorded traffic secret from a quantum computer.")
	if r != nil && r.Answer(readinessProtocol) != "" {
		d.Table(2, [][]string{{"Post-quantum (VPN):", d.AnswerText(r.Answer(readinessProtocol))}})
	}
	for _, c := range vpn.IPsec {
		d.Subheading(c.Software + " connection " + c.Name)
		proposals := c.Proposals
		if proposals == "" {
			proposals = "not set: " + c.Software + "'s default proposals apply"
		}
		rows := [][]string{{"File:", c.File}, {"IKE version:", c.IKEVersion}, {"IKE proposals:", proposals}}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			rows = append(rows, []string{"Set in:", c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			rows = append(rows, []string{"ESP proposals:", esp})
		}
		rows = append(rows, []string{"Post-quantum:", d.AnswerText(c.PostQuantum) + " (" + c.Why + ")"})
		d.Table(4, rows)
		names := []string{}
		for _, a := range c.KeyExchange {
			names = append(names, a.Name)
		}
		if rows := layout.AlgorithmRows(d, names, "(key exchange)", v, vpnreport.PartVPNKex); len(rows) > 0 {
			d.NamedTable(6, layout.AlgorithmColumns(d), rows)
		}
	}
	for _, t := range vpn.WireGuard {
		d.Subheading("WireGuard tunnel " + t.Name)
		peers := wording.Count(t.Peers, "peer") + ", " + strconv.Itoa(t.PeersWithPresharedKey) + " with a pre-shared key"
		if t.PeersKeyElsewhere > 0 {
			peers += ", " + strconv.Itoa(t.PeersKeyElsewhere) + " with one kept outside the file"
		}
		rows := [][]string{{"File:", t.File + " (" + t.Source + ")"}, {"Peers:", peers}}
		if t.PostQuantum != "" {
			rows = append(rows, []string{"Post-quantum:", d.AnswerText(t.PostQuantum) + " (" + t.Why + ")"})
		}
		d.Table(4, rows)
		names := []string{}
		for _, a := range t.KeyExchange {
			names = append(names, a.Name)
		}
		d.NamedTable(6, layout.AlgorithmColumns(d), layout.AlgorithmRows(d, names, "(key exchange)", v, vpnreport.PartWireGuardKex))
	}
	if len(vpn.NotRead) > 0 {
		d.Line(2, "Not readable (run as root to read them): "+strings.Join(vpn.NotRead, ", "))
	}
}

// AddToCBOM adds a protocol component for each IPsec connection and
// WireGuard tunnel, pointing at the key exchanges it allows. An IPsec key
// exchange is the same component a network scan of IKE gives (ML-KEM as an
// additional key exchange, as the scan tests it). The proposals as written
// are kept in a property, so nothing is lost.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, c := range report.VPN.IPsec {
		properties := []subject.Property{{Name: "clavesight:source", Value: c.File}, {Name: "clavesight:ike-version", Value: c.IKEVersion},
			{Name: "clavesight:ike-proposals", Value: c.Proposals}}
		if c.Proposals == "" {
			properties[2].Value = "not set: " + c.Software + "'s default proposals"
		}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			properties = append(properties, subject.Property{Name: "clavesight:ike-proposals-set-in", Value: c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			properties = append(properties, subject.Property{Name: "clavesight:esp-proposals", Value: esp})
		}
		version := "2"
		if c.IKEVersion == "IKEv1" {
			version = "1"
		}
		// The key exchanges are the same components a network scan of IKE
		// gives, with ML-KEM as an additional key exchange, as the scan
		// tests it. IKEv2 lists them as its transform types too.
		classical, mlkem := []ikereport.AlgorithmReport{}, []ikereport.AlgorithmReport{}
		for _, a := range c.KeyExchange {
			if a.ID >= 35 && a.ID <= 37 {
				mlkem = append(mlkem, a)
			} else {
				classical = append(classical, a)
			}
		}
		component := subject.ProtocolComponent{
			Ref:        "protocol:ipsec:" + c.File + ":" + c.Name,
			Name:       c.Software + " connection " + c.Name,
			Kind:       "ike",
			Version:    version,
			Properties: properties,
			Assets: append(ike.Assets("ke", subject.KeyExchange, classical),
				ike.Assets("additional-ke", subject.KeyExchange, mlkem)...),
		}
		if version == "2" && len(c.KeyExchange) > 0 {
			component.IKEv2 = &subject.IKETransforms{KeyExchange: classical, Additional: mlkem}
		}
		b.AddProtocol(component)
	}
	for _, t := range report.VPN.WireGuard {
		var algorithms []subject.Asset
		for _, a := range t.KeyExchange {
			algorithms = append(algorithms, subject.Algorithm{Name: a.Name, Role: subject.KeyExchange, Primitives: a.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:  "protocol:wireguard:" + t.File,
			Name: "WireGuard tunnel " + t.Name,
			Kind: "other",
			Properties: []subject.Property{{Name: "clavesight:source", Value: t.File + " (" + t.Source + ")"},
				{Name: "clavesight:wireguard-peers", Value: strconv.Itoa(t.Peers)},
				{Name: "clavesight:wireguard-peers-with-preshared-key", Value: strconv.Itoa(t.PeersWithPresharedKey)}},
			Assets: algorithms,
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionVPN }
