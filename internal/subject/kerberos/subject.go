// Package kerberos is the subject (see package subject) of Kerberos's own settings: the
// encryption types that krb5.conf allows, and those of the keys that a server makes
// (kdc.conf). Many networks log in with Kerberos.
//
// Reading them is package collectors/kerberos. What a Red Hat crypto policy allows Kerberos
// is part of the policy (package cryptopolicy). None of the types uses a public key, so they
// have no part in the answers about post-quantum readiness.
package kerberos

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "kerberos"

// partType names the verdicts on encryption types in the report's verdicts.
const partType = "kerberos_encryption_type"

// Subject holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Sectioned = Subject{}
	_ subject.Showing   = Subject{}
)

func (Subject) Name() string { return Name }

// Section puts it with the platforms: it is neither TLS nor SSH.
func (Subject) Section() subject.Section { return subject.SectionPlatforms }

// Shown says which findings the section shows with their verdicts.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{"Kerberos setting "}} }

// ReadinessAnswer is empty, and Readiness gives no parts: there is no public key.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

func (Subject) Present(report *hostreport.Report) bool { return len(report.Kerberos) > 0 }

// Judge classifies each type by its cipher and checksum.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, setting := range report.Kerberos {
		for _, t := range setting.Types {
			verdict := subject.NotFallback.Classify(c, subject.ProtocolHost, "", t.Name, t.Primitives)
			f.Judge(partType, t.Name, verdict)
			f.NoteAbout("Kerberos setting `"+setting.Name+"`"+place(setting), "allows encryption type "+t.Name, verdict)
		}
	}
}

// place says where a setting is.
func place(setting kerberosreport.Setting) string {
	text := " in " + setting.File
	if setting.Realm != "" {
		text = " of realm " + setting.Realm + text
	}
	if setting.Container != "" {
		text += " in " + setting.Container
	}
	return text
}

// in is the start of a component's name for a container's setting.
func in(container string) string {
	if container == "" {
		return ""
	}
	return container + ":"
}

// titles say what each setting is about.
var titles = map[string]string{
	kerberosreport.Permitted: "Encryption types that Kerberos may use",
	kerberosreport.Login:     "Encryption types asked for at login",
	kerberosreport.Service:   "Encryption types asked for to use a service",
	kerberosreport.Keys:      "Keys that the server makes for its accounts",
	kerberosreport.MasterKey: "Key that the server's database is encrypted with",
}

// Draw shows each setting with its types, classified.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	d.Heading("KERBEROS")
	d.Explain("Many networks log in with Kerberos. This section lists the encryption types that its own settings name, for its tickets and messages. " +
		"None of them uses a public key, so quantum computers do not break them.")
	for _, setting := range report.Kerberos {
		title := titles[setting.Name]
		if setting.Name == kerberosreport.Permitted && setting.Server {
			title = "Encryption types that the Kerberos server may use"
		}
		if title == "" {
			title = "Encryption types"
		}
		d.Subheading(title)
		d.Table(4, [][]string{{"Setting:", "`" + setting.Name + "`" + place(setting)}})
		rows := [][]string{}
		for _, t := range setting.Types {
			rows = append(rows, []string{t.Name, d.VerdictCell(v.Of(partType, t.Name))})
		}
		d.NamedTable(4, []string{"NAME", d.VerdictColumn()}, rows)
	}
}

// AddToCBOM adds a component for each setting, which points at its algorithms.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, setting := range report.Kerberos {
		assets := []subject.Asset{}
		for _, t := range setting.Types {
			assets = append(assets, subject.Algorithm{Name: t.Name, Role: subject.Encryption, Primitives: t.Primitives})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:  "protocol:kerberos:" + in(setting.Container) + setting.File + ":" + setting.Realm + ":" + setting.Name,
			Name: "Kerberos (" + setting.Name + place(setting) + ")", Kind: "other", Version: "5", Assets: assets,
			Properties: []subject.Property{{Name: "clavesight:source", Value: setting.File}},
		})
	}
}
