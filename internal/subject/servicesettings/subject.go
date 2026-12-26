// Package servicesettings is the service TLS settings subject (see package
// subject): what the configuration of the services installed on a Linux or
// FreeBSD machine says about TLS. A library that can do post-quantum key
// exchange does not mean a service is told to use it, and the setting that
// stops it is the thing to change. The settings are read by
// scan/host/collectors/servicesettings; this package works only from the report.
//
// Only a setting that rules it out changes a readiness answer: an unset one
// leaves the library's own lists, which the machine's libraries answer for. It
// reads stopped services too, which connecting to them (subject services)
// cannot. How the programs are put together, and how to add one, is in
// service.go.
package servicesettings

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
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

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives a part for each setting that rules post-quantum key exchange
// out, saying what to change.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, r := range Restrictions(report) {
		if !r.Counts() {
			continue
		}
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, What: rowName(r.Setting), Path: r.Setting.File, Item: Key(r.Setting),
			PostQuantum: hostreport.ReadyNo, Why: settingWhere(r.Setting) + " " + r.Why + subject.ToFix(report.Trust, fixFor(r))})
	}
	return subject.OfKind(hostreport.KindSetting, subject.Settings(parts))
}

// Rows is what the settings add to the software tables.
func (s Subject) Rows(report *hostreport.Report, v *judgement.Report, _ subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Extra:   s.extraRows(report),
		Reasons: s.policyReasons(report, v),
	}
}

// extraRows gives a row for each other setting read: those that hold nothing
// back, and those that would but only for connections from the machine
// itself, which cannot be recorded on the way (see Restriction.Counts).
func (Subject) extraRows(report *hostreport.Report) []subject.ExtraRow {
	ruledOut := map[string]Restriction{}
	for _, r := range Restrictions(report) {
		ruledOut[Key(r.Setting)] = r
	}
	rows, together := []subject.ExtraRow{}, byContainer(report)
	for _, s := range report.ServiceSettings {
		r, restricted := ruledOut[Key(s)]
		remark, only := remarkOn(s, together[s.Container])
		reason := settingWhere(s) + ": nothing seen that holds it back"
		switch {
		case restricted && r.Counts():
			continue // a part of the answer: Stacks has it
		case s.Unused != "":
			reason = settingWhere(s) + " has no effect: " + whyUnused(s)
		case restricted:
			reason = settingWhere(s) + " " + r.Why + " (local connections only, so not counted)"
		case remark != "":
			reason = settingWhere(s) + " " + remark
		}
		rows = append(rows, subject.ExtraRow{Name: rowName(s), Kind: hostreport.KindSetting, Reason: reason, Path: s.File, Item: Key(s),
			Only: only && !restricted && s.Unused == ""})
	}
	return rows
}

// whyUnused puts Setting.Unused in words.
func whyUnused(s servicereport.Setting) string {
	switch s.Unused {
	case servicereport.UnusedNoTLS:
		return "it is in a site that takes no TLS connections"
	case servicereport.UnusedOtherSite:
		return "several sites share the port, and " + s.Service + " takes this setting from the first (default) one only"
	case servicereport.UnusedReplaced:
		return "other settings take its place"
	case servicereport.UnusedNotImported:
		return "it is in a piece that no site imports"
	case servicereport.UnusedPlace:
		return s.Service + " ignores this setting there"
	}
	return s.Unused
}

// Key tells one setting from another: its place in a file.
func Key(s servicereport.Setting) string { return Where(s) + " " + s.Name }

// rowName is how a setting is named in the software tables.
func rowName(s servicereport.Setting) string {
	service := strings.TrimSpace(s.Service + " " + s.Version)
	if isBuiltIn(s) {
		return service + " " + builtInGroups(s) + inContainer(s)
	}
	return service + " setting `" + s.Name + "`" + inContainer(s)
}

// builtInGroups names what is built in: "key exchange groups", or those for one use
// ("key exchange groups for HTTP/3").
func builtInGroups(s servicereport.Setting) string { return "key exchange groups" + builtInFor(s) }

// builtInFor is " for HTTP/3" if what is built in is for that alone, "" if it is for all.
func builtInFor(s servicereport.Setting) string {
	if what := serviceOf(s).builtIn[s.Name]; what != "" {
		return " for " + what
	}
	return ""
}

// fixFor is the advice, which for a setting from a command line is not about a line in a file.
func fixFor(r Restriction) string {
	if r.Setting.Line == 0 && !r.Setting.Default {
		return strings.ReplaceAll(r.Fix, "remove the line", "remove the option")
	}
	return r.Fix
}

// settingWhere says where a setting is, and what it says, as the start of
// a sentence about it.
func settingWhere(s servicereport.Setting) string {
	switch {
	case isBuiltIn(s):
		return "its own list" + builtInFor(s) + " (`" + s.Value + "`)"
	case s.Default:
		return "`" + s.Name + "` is not set, and its default (`" + shownValue(s) + "`)"
	}
	if s.Line == 0 {
		return "the setting (`" + s.Name + " " + shownValue(s) + "`)" // from a command line
	}
	return "line " + strconv.Itoa(s.Line) + " (`" + s.Name + " " + shownValue(s) + "`)"
}

// titleStart is how the findings about a setting begin.
const titleStart = "setting of "

// findingTitle names a setting in the findings. It has the setting's name as
// well as its place, as one line can hold several (HAProxy's bind).
func findingTitle(s servicereport.Setting) string {
	return titleStart + s.Service + " " + SettingName(s) + " at " + Where(s)
}

// Shown says those findings are in the rows of the Settings table (policyReasons).
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{titleStart}} }

// Judge classifies the TLS versions the settings switch on by name, and the cipher
// suites their lists allow (judgeCiphers).
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	alone := map[string]bool{} // the settings that switch TLS 1.3 off
	for _, r := range Restrictions(report) {
		if r.Why == noTLS13 {
			alone[Key(r.Setting)] = true
		}
	}
	for _, s := range report.ServiceSettings {
		judgeCiphers(s, report.ServiceSettings, c, f)
		// TLS 1.2 is a fallback only beside TLS 1.3, which alone has
		// post-quantum key exchange, and only if the software has it. A
		// setting that does not name TLS 1.3 may still leave it on: it gives
		// the lowest version ("ssl_min_protocol = TLSv1.2"), or is a switch
		// for one version (vsftpd). One that gives the highest is reported
		// by itself.
		fallback := subject.MachineTLSFallback(report)
		if alone[Key(s)] {
			fallback = subject.NotFallback
		}
		for _, version := range VersionsNamed(s) {
			verdict := fallback.Classify(c, subject.ProtocolTLS, "", version, []string{strings.Replace(version, " ", "-", 1)})
			f.Judge(partVersion, version, verdict)
			if counts(s) {
				f.NoteAbout(findingTitle(s), "Protocol version "+version, verdict)
			}
		}
	}
}

// SettingName names a setting for a reader.
func SettingName(s servicereport.Setting) string {
	switch {
	case isBuiltIn(s):
		return "its built-in " + builtInGroups(s)
	case s.Default:
		return "`" + s.Name + "` (not set)"
	}
	return "`" + s.Name + "`"
}

// shownValue is a setting's value, saying so if it was set to nothing.
func shownValue(s servicereport.Setting) string {
	if s.Value == "" {
		if s.Service == servicereport.HAProxy {
			return "(on)" // a word that stands alone
		}
		return "(empty)"
	}
	return s.Value
}

// Where is the file, the line if the setting is in it, and the container if the
// file is in one.
func Where(s servicereport.Setting) string {
	where := s.File
	if !s.Default && s.Line > 0 { // one from a command line has none
		where += " line " + strconv.Itoa(s.Line)
	}
	return where + inContainer(s)
}

// inContainer is " in Docker container web" for a setting of a service there.
func inContainer(s servicereport.Setting) string {
	if s.Container == "" {
		return ""
	}
	return " in " + s.Container
}

// partVersion names the verdicts on the versions in the report's verdicts.
const partVersion = "service_setting_version"

// policyReasons says, for each setting that names a TLS version, or allows a cipher
// suite, the policy finds non-compliant, so in its row of the Settings table.
func (Subject) policyReasons(report *hostreport.Report, v *judgement.Report) map[string]string {
	reasons := map[string]string{}
	for _, s := range report.ServiceSettings {
		start := findingTitle(s) + ": "
		for _, line := range v.NonCompliant {
			if finding, found := strings.CutPrefix(line, start); found {
				key := subject.RowKey(rowName(s), s.File, Key(s))
				reasons[key] = strings.TrimSpace(reasons[key] + " Non-compliant by the policy: " + lowerFirst(finding) + ".")
			}
		}
	}
	return reasons
}

// lowerFirst makes the first letter of a finding lower case, to follow a
// colon.
func lowerFirst(text string) string {
	if text == "" {
		return text
	}
	return strings.ToLower(text[:1]) + text[1:]
}

// Draw writes nothing: the settings are rows of the Settings table in the
// TLS software (Stacks, extraRows and policyReasons).
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// componentPrefix starts the references of the services' components.
const componentPrefix = "service-settings:"

// AddToCBOM adds a component for each service whose configuration says
// something about TLS, with each setting as written and where. It gives no
// verdicts: the CBOM holds facts only.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	names, byService := []string{}, map[string][]servicereport.Setting{}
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
func commonVersion(settings []servicereport.Setting) string {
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
func settingFact(s servicereport.Setting, version string) string {
	text := s.Name + " " + shownValue(s) + " (" + Where(s)
	switch {
	case isBuiltIn(s):
		text = "built-in " + builtInGroups(s) + " " + s.Value + " (" + Where(s)
	case s.Default:
		text = s.Name + " not set, so " + s.Value + " (" + Where(s)
	}
	if s.Version != "" && s.Version != version {
		text += ", version " + s.Version
	}
	if s.LocalOnly {
		text += ", local connections only"
	}
	if s.Unused != "" {
		text += ", no effect"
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
