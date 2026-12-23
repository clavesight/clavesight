// Package schannel is the Windows SChannel subject (see package subject):
// what SChannel, Windows' own TLS, allows. Windows programs that use the
// system's TLS (IIS, Remote Desktop, SQL Server, PowerShell, curl.exe, .NET,
// Exchange and many more) all get what SChannel allows, so its settings
// matter as much as a Linux machine's crypto policy.
//
// Everything about it is here: reading the registry (reader.go, with
// read_windows.go for the real registry), describing it in the report's
// words (collect.go), judging it, the readiness part, the SCHANNEL section
// of the report and its CBOM components (this file).
package schannel

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/subject"
	tlssubject "github.com/clavesight/clavesight/internal/subject/tls"
)

// Name is the subject's name.
const Name = "schannel"

// findingsName is how the policy's findings name SChannel ("SChannel: allows
// TLS 1.0 (server)").
const findingsName = "SChannel"

// Subject is SChannel as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
	_ subject.Showing = Subject{}
)

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{findingsName}}
}

// ReadinessAnswer is empty: SChannel's part counts towards the TLS
// answer, which is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return report.SChannel != nil }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives one part: whether SChannel's groups include an ML-KEM group
// that is switched on. The part names the SChannel DLL, which programs load
// to use it, so the machine's "in use" column can tell if it is used.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	s := report.SChannel
	if s == nil {
		return nil
	}
	return []subject.StackPart{{PQPart: part(s), File: s.DLL}}
}

// part judges Windows' SChannel by its TLS groups.
func part(s *windowsreport.SChannel) hostreport.PQPart {
	part := hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: windowsreport.NameSChannel, Version: strconv.Itoa(s.WindowsBuild), What: windowsreport.NameSChannel + " (build " + strconv.Itoa(s.WindowsBuild) + ")",
		PostQuantum: hostreport.ReadyNo, Why: "SChannel's group list has no ML-KEM group"}
	ready := false
	for _, g := range s.Groups {
		if !catalogue.HasKEM(g.Primitives) {
			continue
		}
		if g.Status == windowsreport.StatusEnabled {
			if !ready { // the first is named; the answer rests on them all
				part.Ready(g.Name + " is switched on")
				ready = true
			}
			part.RestsOn = append(part.RestsOn, slices.DeleteFunc(slices.Clone(g.Primitives), func(p string) bool { return !catalogue.IsKEM(p) })...)
			continue
		}
		if ready {
			continue
		}
		part.BySettings = true
		part.Why = "the ML-KEM groups are not switched on (" + g.Name + ": " + g.Status + ")"
	}
	if sides := withoutTLS13(s); ready && len(sides) > 0 {
		part.NotReadyBySettings("the ML-KEM groups are switched on, but they need TLS 1.3, which is not (" + strings.Join(sides, ", ") + ")")
	}
	return part
}

// withoutTLS13 lists the sides ("server: disabled") for which TLS 1.3 is not
// switched on. The groups are one list for both sides, so where either lacks
// TLS 1.3 the machine is not ready: its services, or its programs, cannot use
// the ML-KEM groups. A report that does not list TLS 1.3 says nothing of it.
func withoutTLS13(s *windowsreport.SChannel) []string {
	sides := []string{}
	for _, p := range s.Protocols {
		if p.Name == "TLS 1.3" && p.Status != windowsreport.StatusEnabled {
			sides = append(sides, p.Side+": "+p.Status)
		}
	}
	return sides
}

// Judge classifies every protocol version, suite, group and signature
// scheme that can be used, as the network scan classifies them, and the
// smallest keys accepted where suites using them are on.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	s := report.SChannel
	if s == nil {
		return
	}
	// Windows' own order of the groups decides, for what is switched on.
	enabled := []subject.Exchange{}
	for _, group := range s.Groups {
		if group.Status == windowsreport.StatusEnabled {
			enabled = append(enabled, subject.Exchange{Name: group.Name, Primitives: group.Primitives})
		}
	}
	fallback := subject.FallbackInOrder(c, subject.ProtocolTLS, enabled)
	if len(withoutTLS13(s)) > 0 {
		fallback = subject.NotFallback // the post-quantum groups cannot be used
	}
	for i := range s.Protocols {
		version := &s.Protocols[i]
		judgeEntry(c, f, fallback, "", windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(version.Name, version.Side), version, "allows "+version.Name+" ("+version.Side+")")
	}
	lists := []struct {
		fallback subject.Fallback // whether what is classical is a fallback
		use      string           // see Classifier.ClassifyAs
		what     string
		part     string
		entries  []windowsreport.SChannelEntry
	}{
		{fallback, "", "allows cipher suite ", windowsreport.PartSChannelSuite, s.CipherSuites},
		{fallback, subject.UseKeyExchange, "allows group ", windowsreport.PartSChannelGroup, s.Groups},
		{subject.NotFallback, subject.UseEndEntity, "allows signature scheme ", windowsreport.PartSChannelScheme, s.SignatureSchemes},
	}
	for _, list := range lists {
		for i := range list.entries {
			judgeEntry(c, f, list.fallback, list.use, list.part, list.entries[i].Name, &list.entries[i], list.what+list.entries[i].Name)
		}
	}
	for i := range s.KeySizes {
		k := &s.KeySizes[i]
		if len(k.Primitives) == 0 {
			continue
		}
		verdict := c.Classify(subject.ProtocolTLS, k.Name, k.Primitives)
		f.Judge(windowsreport.PartSChannelKeySize, windowsreport.KeySizeItem(k.Name, k.Bits), verdict)
		f.NoteAbout(findingsName, "accepts keys down to "+strconv.Itoa(k.Bits)+" bits for "+k.Name+" ("+k.Setting+")", verdict)
	}
}

// judgeEntry classifies one SChannel entry that can be used: enabled, or
// used when an application asks for it (which the finding says). Disabled
// and unsupported entries are not classified.
func judgeEntry(c subject.Classifier, f subject.HostFindings, fallback subject.Fallback, use, part, item string, e *windowsreport.SChannelEntry, what string) {
	if e.Status != windowsreport.StatusEnabled && e.Status != windowsreport.StatusOnRequest {
		return
	}
	primitives := e.Primitives
	if part == windowsreport.PartSChannelSuite {
		primitives = tlssubject.SuitePrimitives(primitives)
	}
	verdict := fallback.Classify(c, subject.ProtocolTLS, use, e.Name, primitives)
	f.Judge(part, item, verdict)
	if e.Status == windowsreport.StatusOnRequest {
		what += " (" + e.Status + ")"
	} else if strings.HasPrefix(e.Setting, "Windows default") {
		what += " (" + e.Setting + ")"
	}
	f.NoteAbout(findingsName, what, verdict)
}

// Draw shows what Windows' own TLS allows, classified.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	s := report.SChannel
	d.Heading("SCHANNEL")
	d.Explain("SChannel is Windows' own TLS, used by Windows itself and by most Windows programs. This section shows what its settings allow.")
	d.Table(2, [][]string{
		{"Defaults for:", fmt.Sprintf("Windows build %d", s.WindowsBuild)},
		{"Read from:", strings.Join(s.RegistryKeys, ", ")},
	})

	d.Subheading("Protocol versions (server / client)")
	// One row per version: both sides side by side.
	rows := [][]string{}
	for i := 0; i+1 < len(s.Protocols); i += 2 {
		server, client := s.Protocols[i], s.Protocols[i+1]
		verdict := v.Of(windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(server.Name, server.Side))
		if verdict.Classification == "" {
			verdict = v.Of(windowsreport.PartSChannelProtocol, windowsreport.ProtocolSideItem(client.Name, client.Side))
		}
		rows = append(rows, []string{server.Name, server.Status, client.Status, d.VerdictCell(verdict)})
	}
	d.NamedTable(4, []string{"VERSION", "SERVER", "CLIENT", d.VerdictColumn()}, rows)
	for _, p := range s.Protocols {
		if !strings.HasPrefix(p.Setting, "Windows default") {
			d.Line(4, fmt.Sprintf("%s (%s): %s", p.Name, p.Side, p.Setting))
		}
	}

	sections := []struct {
		title   string
		from    string
		part    string
		entries []windowsreport.SChannelEntry
	}{
		{"Cipher suites, in order", s.CipherSuitesFrom, windowsreport.PartSChannelSuite, s.CipherSuites},
		{"Groups (key exchange), in order", s.GroupsFrom, windowsreport.PartSChannelGroup, s.Groups},
		{"Signature schemes", s.SignatureSchemesFrom, windowsreport.PartSChannelScheme, s.SignatureSchemes},
	}
	for _, section := range sections {
		d.Subheading(section.title + " (from " + section.from + ")")
		rows := [][]string{}
		for _, e := range section.entries {
			name := e.Name
			if e.WindowsName != "" {
				name += " [" + e.WindowsName + "]"
			}
			status := ""
			if e.Status != "enabled" {
				status = e.Status
				if strings.HasPrefix(e.Setting, "Enabled=0") {
					status += ": " + e.Setting
				}
			}
			verdict := v.Of(section.part, e.Name)
			classification := d.VerdictCell(verdict)
			if verdict.Classification == "" {
				classification = d.NotAssessed("")
			}
			rows = append(rows, []string{name, classification, status})
		}
		d.NamedTable(4, []string{"NAME", d.VerdictColumn(), "STATUS"}, rows)
	}

	d.Subheading("Smallest keys accepted")
	rows = [][]string{}
	for _, k := range s.KeySizes {
		verdict := v.Of(windowsreport.PartSChannelKeySize, windowsreport.KeySizeItem(k.Name, k.Bits))
		classification := d.VerdictCell(verdict)
		if verdict.Classification == "" {
			classification = d.NotAssessed("no suites using it are on")
		}
		rows = append(rows, []string{k.Name, fmt.Sprintf("%d bits", k.Bits), k.Setting, classification})
	}
	d.NamedTable(4, []string{"ALGORITHM", "SMALLEST", "SETTING", d.VerdictColumn()}, rows)
	if len(s.OtherSettings) > 0 {
		d.Subheading("Other SChannel settings (shown, not applied above)")
		for _, setting := range s.OtherSettings {
			d.Line(4, setting)
		}
	}
}

// usable says whether an entry can be used: enabled, or used when an
// application asks for it.
func usable(e windowsreport.SChannelEntry) bool {
	return e.Status == "enabled" || e.Status == "only if an application asks for it"
}

// AddToCBOM adds what SChannel allows: one protocol component per TLS
// version enabled for servers or clients ("protocol:schannel:TLS 1.3"),
// listing the usable cipher suites for that version and pointing at the
// same algorithm components a network scan uses, so what Windows allows
// and what a Windows server offers can be compared. (With no TLS version on
// there is no component, and so no algorithm components for the groups and
// signature schemes either.)
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	s := report.SChannel
	allowed := []subject.Algorithm{}
	for _, g := range s.Groups {
		if usable(g) {
			allowed = append(allowed, subject.Algorithm{Name: g.Name, Role: subject.KeyExchange, Primitives: g.Primitives})
		}
	}
	for _, scheme := range s.SignatureSchemes {
		if usable(scheme) {
			allowed = append(allowed, subject.Algorithm{Name: scheme.Name, Role: subject.Signature, Primitives: scheme.Primitives})
		}
	}

	// The versions on for either side, in order, with what each side has.
	sides := map[string][]string{}
	order := []string{}
	for _, p := range s.Protocols {
		if !usable(p) || !strings.HasPrefix(p.Name, "TLS ") {
			continue
		}
		if sides[p.Name] == nil {
			order = append(order, p.Name)
		}
		sides[p.Name] = append(sides[p.Name], p.Side+": "+p.Status+" ("+p.Setting+")")
	}
	source := subject.Property{Name: "clavesight:source", Value: "SChannel settings in the registry (Windows build " + fmt.Sprint(s.WindowsBuild) + ")"}
	for _, version := range order {
		suites := []subject.CipherSuite{}
		properties := []subject.Property{source}
		for _, side := range sides[version] {
			properties = append(properties, subject.Property{Name: "clavesight:schannel-side", Value: side})
		}
		for _, suite := range s.CipherSuites {
			isTLS13 := !strings.Contains(suite.Name, "_WITH_")
			if !usable(suite) || isTLS13 != (version == "TLS 1.3") {
				continue
			}
			cs := subject.CipherSuite{Name: suite.Name, Primitives: suite.Primitives}
			if _, id, _, found := tlsreport.CipherSuiteByName(suite.Name); found {
				cs.ID = fmt.Sprintf("0x%04X", id)
			}
			suites = append(suites, cs)
			if suite.Status != "enabled" {
				properties = append(properties, subject.Property{Name: "clavesight:cipher-suite", Value: suite.Name + ": " + suite.Status})
			}
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref: "protocol:schannel:" + version, Name: version + " (allowed by SChannel)",
			Kind: "tls", Version: strings.TrimPrefix(version, "TLS "),
			CipherSuites: suites, Assets: subject.TLSAssets(version, allowed), Properties: properties,
		})
	}
}

// dll is where SChannel's DLL is, under the Windows folder.
func dll(systemRoot string) string {
	if systemRoot == "" {
		return ""
	}
	return filepath.Join(systemRoot, "System32", "schannel.dll")
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
