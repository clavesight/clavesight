// Package servicesettings is the service TLS settings subject (see package
// subject): what the configuration of the services installed on a Linux or
// FreeBSD machine says about TLS. A library that can do post-quantum key
// exchange does not mean a service is told to use it, and the setting that
// stops it is the thing to change.
//
// Only a setting that rules it out changes a readiness answer: an unset one
// leaves the library's own lists, which the machine's libraries answer for. It
// reads stopped services too, which connecting to them (subject services)
// cannot. How the programs are put together, and how to add one, is in
// service.go.
package servicesettings

import (
	"runtime"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "service-settings"

// Subject is the services' TLS settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Showing   = Subject{}
	_ subject.Referring = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return len(report.ServiceSettings) > 0 }

// Collect reads the settings. Windows' services use SChannel, whose settings
// are read by their own subject.
func (Subject) Collect(report *hostreport.Report, root string, _ subject.Workspace) {
	if runtime.GOOS != "windows" {
		report.ServiceSettings = Read(root)
	}
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// StackKind says these parts are not libraries (see subject.Kinded).
func (Subject) StackKind() string { return hostreport.KindSetting }

// Stacks gives a part for each setting that rules post-quantum key exchange
// out, saying what to change.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, r := range Restrictions(report) {
		if !r.Counts() {
			continue
		}
		s := r.Setting
		where := "line " + strconv.Itoa(s.Line) + " (`" + s.Name + " " + shownValue(s) + "`)"
		if s.Default {
			where = "`" + s.Name + "` is not set (`" + s.Value + "`)"
		}
		what := rowName(s)
		if isBuiltIn(s) {
			where = "its own list (`" + s.Value + "`)"
		}
		parts = append(parts, hostreport.PQPart{Protocol: "TLS", What: what, Path: s.File,
			PostQuantum: hostreport.ReadyNo, Why: where + " " + r.Why + ". To fix: " + r.Fix})
	}
	return subject.Settings(parts)
}

// rowName is how a setting that rules out post-quantum key exchange is named
// in the software tables.
func rowName(s hostreport.ServiceSetting) string {
	service := strings.TrimSpace(s.Service + " " + s.Version)
	if isBuiltIn(s) {
		return service + " key exchange groups"
	}
	return service + " setting `" + s.Name + "`"
}

// titleStart is how the findings about a setting begin.
const titleStart = "setting of "

// Shown says those findings are listed in this section.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{titleStart}} }

// Judge classifies the TLS versions the settings switch on by name. Cipher
// lists are shown but not judged.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, s := range report.ServiceSettings {
		for _, version := range versionsNamed(s) {
			verdict := c.ClassifyAs(subject.ProtocolTLS, "", version, []string{strings.Replace(version, " ", "-", 1)})
			f.Judge(partVersion, version, verdict)
			if !s.LocalOnly {
				f.NoteAbout(titleStart+s.Service+" at "+Where(s), "Protocol version "+version, verdict)
			}
		}
	}
}

// SettingName names a setting for a reader.
func SettingName(s hostreport.ServiceSetting) string {
	switch {
	case isBuiltIn(s):
		return "its built-in key exchange groups"
	case s.Default:
		return "`" + s.Name + "` (not set)"
	}
	return "`" + s.Name + "`"
}

// shownValue is a setting's value, saying so if it was set to nothing.
func shownValue(s hostreport.ServiceSetting) string {
	if s.Value == "" {
		if s.Service == serviceconf.HAProxy.Name {
			return "(on)" // a word that stands alone
		}
		return "(empty)"
	}
	return s.Value
}

// Where is the file, and the line if the setting is in it.
func Where(s hostreport.ServiceSetting) string {
	if s.Default {
		return s.File
	}
	return s.File + " line " + strconv.Itoa(s.Line)
}

// partVersion names the verdicts on the versions in the report's verdicts.
const partVersion = "service_setting_version"

// Draw writes a row for each setting, then the findings about them.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	if len(report.ServiceSettings) == 0 {
		return
	}
	d.Heading("SERVICE TLS SETTINGS")
	d.Explain("What the configuration of installed services says about TLS. A setting that is not listed is left to the TLS library, unless a row says the service has its own default.")
	d.Note("A setting that holds back post-quantum key exchange is also a row of the Settings table in the TLS software above, which gives the reason and how to fix it: the row here points to it. " +
		"A setting that holds nothing back (\u201cnone seen\u201d) is listed only here.")
	effects := map[string]string{}
	key := func(s hostreport.ServiceSetting) string { return Where(s) + " " + s.Name }
	for _, r := range Restrictions(report) {
		if r.Counts() {
			effects[key(r.Setting)] = "holds it back: see " + subject.SeeRow(subject.RowKey(rowName(r.Setting), r.Setting.File))
		} else {
			effects[key(r.Setting)] = r.Why + " (local connections only, so not counted)"
		}
	}
	rows := [][]string{{"SERVICE", "SETTING", "VALUE", "EFFECT ON POST-QUANTUM", "WHERE"}}
	for _, s := range report.ServiceSettings {
		effect := effects[key(s)]
		if effect == "" {
			effect = "none seen"
		}
		service := s.Service
		if s.Version != "" {
			service += " " + s.Version
		}
		name, value := s.Name, shownValue(s)
		switch {
		case isBuiltIn(s):
			name, value = "(none: built in)", s.Value
		case s.Default:
			value = "(not set) " + value
		}
		rows = append(rows, []string{service, name, value, effect, Where(s)})
	}
	d.HeadedTable(2, rows)
	ours := []string{}
	for _, line := range v.NonCompliant {
		if strings.HasPrefix(line, titleStart) {
			ours = append(ours, line)
		}
	}
	if len(ours) > 0 {
		d.List("Non-compliant:", ours)
	}
}

// componentPrefix starts the references of the services' components.
const componentPrefix = "service-settings:"

// AddToCBOM adds a component for each service whose configuration says
// something about TLS, with each setting as written and where. It gives no
// verdicts: the CBOM holds facts only.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	names, byService := []string{}, map[string][]hostreport.ServiceSetting{}
	for _, s := range report.ServiceSettings {
		if _, seen := byService[s.Service]; !seen {
			names = append(names, s.Service)
		}
		byService[s.Service] = append(byService[s.Service], s)
	}
	for _, name := range names {
		settings := byService[name]
		version := commonVersion(settings)
		properties := []subject.Property{}
		for _, s := range settings {
			properties = append(properties, subject.Property{Name: "clavesight:tls-setting", Value: settingFact(s, version)})
		}
		b.AddApplication(subject.ApplicationComponent{Ref: componentPrefix + name, Name: name, Version: version,
			Description: "TLS settings read from its configuration", Properties: properties})
	}
}

// commonVersion is the service's version, if the settings that give one
// agree: two installations (PostgreSQL's clusters) can differ.
func commonVersion(settings []hostreport.ServiceSetting) string {
	version := ""
	for _, s := range settings {
		switch {
		case s.Version == "" || s.Version == version:
		case version == "":
			version = s.Version
		default:
			return ""
		}
	}
	return version
}

// settingFact puts one setting in words: its name, value and place. version
// is the component's, so that only a different one is said here.
func settingFact(s hostreport.ServiceSetting, version string) string {
	text := s.Name + " " + shownValue(s) + " (" + Where(s)
	switch {
	case isBuiltIn(s):
		text = "built-in key exchange groups " + s.Value + " (" + Where(s)
	case s.Default:
		text = s.Name + " not set, so " + s.Value + " (" + Where(s)
	}
	if s.Version != "" && s.Version != version {
		text += ", version " + s.Version
	}
	if s.LocalOnly {
		text += ", local connections only"
	}
	return text + ")"
}

// MachineRefs says that each machine has its own such components: the same
// service is set differently on different machines.
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: componentPrefix, PerMachine: true}}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionTLS }
