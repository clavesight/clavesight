// Package services is the listening services subject (see package subject):
// what the services running on the machine accept when connected to. The
// libraries say what the machine's software can do; a service can still
// switch post-quantum key exchange off, and only asking it shows that.
//
// It is filled only when asked for (--probe-services): the host scan connects
// to the ports this package chooses (targets.go; hostscan/services.go).
// Here the results are turned into readiness parts, each saying what stops a
// service that is not ready, judged by the policy, and drawn.
package services

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
	"github.com/clavesight/clavesight/internal/subject/tls"
)

// Name is the subject's name.
const Name = "services"

// Subject is the listening services as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host       = Subject{}
	_ subject.Probing    = Subject{}
	_ subject.Concluding = Subject{}
	_ subject.Showing    = Subject{}
)

// titleStart is how title begins.
const titleStart = "service on port "

// Shown says the findings about services are listed in this section.
func (Subject) Shown() subject.Shown { return subject.Shown{Starts: []string{titleStart}} }

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return report.ServiceCheck != nil }

// Collect does nothing: the ports are known only once the running programs
// are, and the host scan makes the connections (see Targets).
func (Subject) Collect(*hostreport.Report, string, *subject.Workspace) {}

// Readiness gives no parts: see Conclude.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// title names a service in the readiness summary and the findings. A site
// other than the port's default says so, so that its findings stay apart.
func title(s entry) string {
	text := titleStart + strconv.Itoa(s.Port) + " (" + programs(s.service) + ")"
	if s.Container != "" {
		text += " in " + s.Container
	}
	if s.site != "" {
		text += " for " + s.site
	}
	return text
}

// programs names who listens: the programs, and the kind of Java server one
// of them is, where told ("java: Tomcat").
func programs(s servicereport.Service) string {
	text := strings.Join(s.Programs, ", ")
	if s.Application != "" {
		text += ": " + s.Application
	}
	return text
}

// where says which port a service is, for a table or a label: the port, and
// the container and site when it is not the machine's own default.
func where(s entry) string {
	text := strconv.Itoa(s.Port)
	if s.Container != "" {
		text += " in " + s.Container
	}
	if s.site != "" {
		text += " for " + s.site
	}
	return text
}

// service is the report's entry, under a name that lets it be embedded (see
// subject.ReportService).
type service = servicereport.Service

// entry is a service as the readiness parts, the judging, the table and the
// CBOM treat it: the port's default answer, or what one of its other sites
// accepted.
type entry struct {
	service
	site string // the host name sent; empty for the port's default answer
}

// entries lists the services with each of their other sites after them, as
// entries of their own (site set, TLS the site's), so that a site is treated
// like a port. A machine whose ports have no other sites gets one entry for
// each service.
func entries(check *servicereport.Check) []entry {
	all := []entry{}
	for _, s := range check.Services {
		all = append(all, entry{service: s})
		for _, site := range s.Sites {
			other := entry{service: s, site: site.Name}
			other.TLS, other.Sites = site.TLS, nil
			all = append(all, other)
		}
	}
	return all
}

// Conclude gives a readiness part for each service that answered. parts are
// those gathered so far, which tell whether the library a service uses has
// ML-KEM.
func (Subject) Conclude(report *hostreport.Report, parts []hostreport.PQPart) []hostreport.PQPart {
	if report.ServiceCheck == nil {
		return nil
	}
	found := []hostreport.PQPart{}
	for _, s := range entries(report.ServiceCheck) {
		if s.TLS == nil {
			continue
		}
		answer := tlsanswer.Answer(report.Trust, s.TLS)
		why := answer.Why
		if answer.Answer == hostreport.ReadyNo && !report.Trust.HasKEM(catalogue.TLSDefault) {
			// The policy file does not trust what the library and the
			// settings could offer, so they are not the cause, and changing
			// them would not help.
		} else if answer.Answer == hostreport.ReadyNo && s.Container != "" {
			// The libraries and settings compared are the machine's own.
			// Only a Traefik's settings are read there.
			if lines := settingLines(report, s.service); lines != "" {
				why += ". Settings of this program that rule ML-KEM out (some may belong to its other ports): " + lines
			} else {
				why += ". Cause unknown: the service is in a container, whose libraries and settings are not compared" + tlsOptionHint(s.service)
			}
		} else if answer.Answer == hostreport.ReadyNo {
			why += ". " + cause(report, s.service, parts)
			if lines := settingLines(report, s.service); lines != "" {
				// A setting stops it, whether or not the library can do it.
				why += ". Settings of this program that rule ML-KEM out (some may belong to its other ports): " + lines
			}
		}
		found = append(found, hostreport.PQPart{Protocol: hostreport.AnswerTLS, What: title(s), PostQuantum: answer.Answer, Why: why,
			Use: hostreport.UseListening, Programs: s.Programs, Ports: []int{s.Port},
			Kind: hostreport.KindService})
	}
	return found
}

// tlsOptionHint says where else to look for what stops a Traefik in Kubernetes:
// its TLS options can be resources of the cluster, which are not files. The
// cluster is not asked, as that needs a login to it.
func tlsOptionHint(s servicereport.Service) string {
	if !strings.HasPrefix(s.Container, "Kubernetes pod ") || !slices.Contains(s.Programs, "traefik") {
		return ""
	}
	return ". It may be a Kubernetes `TLSOption`, which Clavesight does not read: " +
		"look for `curvePreferences` and `maxVersion` in what `kubectl get tlsoptions.traefik.io -A -o yaml` lists"
}

// cause says what stops a service that is not ready, as far as the library
// it uses tells. The settings that rule it out, where they are read, are
// named after it (settingLines).
func cause(report *hostreport.Report, s servicereport.Service, parts []hostreport.PQPart) string {
	used := librariesOf(report, s, parts)
	if s.Application != "" {
		// A Java program does its own TLS. Libraries it has loaded besides
		// (NSS for Java's PKCS #11, say) only serve it when it asks, so the
		// Java installation is what decides.
		if java := javaParts(used); len(java) > 0 {
			used = java
		}
	}
	names, ready, notReady, settings := []string{}, 0, 0, 0
	for _, part := range used {
		names = append(names, part.Title())
		switch part.PostQuantum {
		case hostreport.ReadyYes:
			ready++
		case hostreport.ReadyNo:
			notReady++
			if part.BySettings {
				settings++
			}
		}
	}
	list := strings.Join(names, ", ")
	switch {
	case len(used) == 0:
		return "Cause unknown: the TLS library it uses was not identified"
	case ready == len(used):
		// It may be a setting that is not read, or the service's own limit.
		return "Cause: its settings or the service itself, not the library (" + list + " can do ML-KEM)"
	case settings == len(used):
		return "Cause: the library's settings (" + list + " does not offer ML-KEM as set up)"
	case notReady == len(used) && s.Application != "" && len(used) == 1 && used[0].Why != "":
		// A Java installation says why in its own words (too old, FIPS mode).
		return "Cause: the Java installation (" + list + "): " + used[0].Why
	case notReady == len(used):
		return "Cause: the library (" + list + " cannot do ML-KEM here)"
	}
	switch {
	case notReady > 0:
		return "Cause unknown: it has loaded " + list + ", and not all of them can do ML-KEM"
	case len(used) == 1:
		return "Cause unknown: it has loaded " + list + ", which may not offer ML-KEM as it is used here"
	}
	return "Cause unknown: it has loaded " + list + ", and not all of them are sure to offer ML-KEM as they are used here"
}

// javaParts are the readiness parts of Java installations among parts.
func javaParts(parts []hostreport.PQPart) []hostreport.PQPart {
	var java []hostreport.PQPart
	for _, part := range parts {
		if part.Name == javareport.NameJava {
			java = append(java, part)
		}
	}
	return java
}

// settingLines names the settings of the service's programs that rule
// post-quantum key exchange out. Which server or virtual host block belongs
// to the port is not worked out, so all of them are named.
func settingLines(report *hostreport.Report, s servicereport.Service) string {
	lines := []string{}
	for _, r := range servicesettings.Restrictions(report) {
		// A layout may give a program with its folder ("postfix/master");
		// a running one is named by its file alone.
		if r.Counts() && r.Setting.Container == s.Container && slices.ContainsFunc(r.Setting.Programs, func(p string) bool { return slices.Contains(s.Programs, path.Base(p)) }) {
			lines = append(lines, servicesettings.SettingName(r.Setting)+" at "+servicesettings.Where(r.Setting)+": to fix, "+r.Fix)
		}
	}
	return strings.Join(lines, "; ")
}

// librariesOf are the parts for the TLS libraries a service's programs have
// loaded (or, for a Go or Java program, the program or installation itself).
// On Windows a service with none of its own uses Windows' SChannel.
func librariesOf(report *hostreport.Report, s servicereport.Service, parts []hostreport.PQPart) []hostreport.PQPart {
	used := map[string]bool{} // the files the service's programs use
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			if slices.ContainsFunc(file.Programs, func(p string) bool { return slices.Contains(s.Programs, p) }) {
				used[file.Path] = true
			}
		}
	}
	found := []hostreport.PQPart{}
	for _, part := range parts {
		if part.Protocol == hostreport.AnswerTLS && part.Path != "" && used[part.Path] {
			found = append(found, part)
		}
	}
	if len(found) == 0 && report.Machine.OS == "windows" {
		for _, part := range parts {
			if part.Protocol == hostreport.AnswerTLS && part.Name == windowsreport.NameSChannel {
				found = append(found, part)
			}
		}
	}
	return found
}

// Judge classifies the TLS versions and cipher suites each service accepted.
// Its key exchange groups are in the section's table and its readiness part,
// and listing every classical group and signature scheme of every service
// would bury the rest. Certificates are left to the machine's own
// certificates, which judge each one once.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, s := range entries(report.ServiceCheck) {
		if s.TLS == nil {
			continue
		}
		accepted := tlsreport.Report{ProtocolVersions: s.TLS.ProtocolVersions, CipherSuites: s.TLS.CipherSuites}
		tls.JudgeWith(&accepted, tls.FallbackOf(s.TLS.KeyExchange, c), c, findings{title(s), f})
	}
}

// findings records one service's TLS verdicts as problems of that service.
type findings struct {
	service string
	host    subject.HostFindings
}

func (f findings) Judge(part, item string, verdict judgement.Verdict) {
	f.host.Judge(part, item, verdict)
}

func (f findings) Note(category, name string, verdict judgement.Verdict) {
	f.host.NoteAbout(f.service, category+" "+name, verdict)
}

func (f findings) NoteLine(_, _, line string) {
	f.host.NoteAbout(f.service, line, judgement.Verdict{Classification: judgement.NonCompliant})
}

// Rows is what the services add to the software tables: that a service has
// something non-compliant, which the LISTENING SERVICES section lists. One
// that has nothing is left as not assessed, since the groups it accepted are
// not judged (see Judge).
func (Subject) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	compliance := map[string]string{}
	if report.ServiceCheck != nil {
		for _, s := range entries(report.ServiceCheck) {
			about := func(line string) bool { return strings.HasPrefix(line, title(s)+": ") }
			if slices.ContainsFunc(v.NonCompliant, about) {
				compliance[subject.RowKey(title(s), "", "")] = d.ClassCell(judgement.NonCompliant, "")
			}
		}
	}
	return subject.TableRows{RowCompliance: compliance}
}

// Draw writes a row for each service that answered, and lists the ports
// that were not checked.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	check := report.ServiceCheck
	if check == nil {
		return
	}
	d.Heading("LISTENING SERVICES")
	d.Explain("This table shows what each service on this machine accepted when connected to from the machine itself.")
	rows := [][]string{{"PORT", "PROGRAM", "SERVICE", "TLS VERSIONS", "TLS 1.3 KEY EXCHANGE", "POST-QUANTUM"}}
	reasons, skipped := []string{}, map[string][]string{}
	for _, s := range entries(check) {
		program := programs(s.service)
		port := where(s)
		if s.TLS == nil {
			if _, seen := skipped[s.NotChecked]; !seen {
				reasons = append(reasons, s.NotChecked)
			}
			skipped[s.NotChecked] = append(skipped[s.NotChecked], port+" ("+program+")")
			continue
		}
		versions, groups := []string{}, []string{}
		for _, v := range s.TLS.ProtocolVersions {
			if v.Supported {
				versions = append(versions, v.Version)
			}
		}
		for _, g := range s.TLS.KeyExchange.TLS13Groups {
			groups = append(groups, g.Name)
		}
		rows = append(rows, []string{port, program, s.Service, strings.Join(versions, ", "),
			strings.Join(groups, ", "), tlsanswer.Answer(report.Trust, s.TLS).Answer})
	}
	// What the table leaves out is said above it, to be read before it.
	for _, s := range check.Services {
		if len(s.NamesSkipped) > 0 {
			d.Note("Not tried as site names on port " + strconv.Itoa(s.Port) + ": " + strings.Join(s.NamesSkipped, "; ") + ".")
		}
	}
	for _, reason := range reasons {
		d.Note("Not checked: " + strings.Join(skipped[reason], ", ") + ": " + reason + ".")
	}
	if !report.Machine.Administrator.IsYes() && slices.ContainsFunc(check.Services, unnamed) {
		d.Note("Run as root to name the unknown programs: without a name, only well-known port numbers are connected to.")
	}
	if len(rows) > 1 {
		d.HeadedTable(2, rows)
	} else {
		d.Note("(no service answered with TLS)")
	}
	listFindings(d, "Non-compliant:", v.NonCompliant)
	listFindings(d, "Could not be judged:", v.NotJudged)
	listFindings(d, "Not covered by the policy:", v.NotCovered)
}

// unnamed says whether the program listening on the port could not be told.
func unnamed(s servicereport.Service) bool {
	return slices.Contains(s.Programs, processreport.UnknownProgram)
}

// listFindings lists those of the machine's findings that are about a
// service.
func listFindings(d subject.Drawing, heading string, lines []string) {
	ours := []string{}
	for _, line := range lines {
		if strings.HasPrefix(line, titleStart) {
			ours = append(ours, line)
		}
	}
	if len(ours) > 0 {
		d.List(heading, ours)
	}
}

// AddToCBOM adds the TLS each service accepted as a network scan of it
// would: a protocol component for each version ("protocol:service:8443:TLS
// 1.3"), with its algorithms and certificates. The ports that were not
// checked are properties of the machine, so that a reader does not take
// them to be missing.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, s := range entries(report.ServiceCheck) {
		port := strconv.Itoa(s.Port)
		program := programs(s.service)
		if s.TLS == nil {
			b.AddMachineProperty(subject.Property{Name: "clavesight:listening-port-not-checked", Value: where(s) + " (" + program + "): " + s.NotChecked})
			continue
		}
		label, ref := program+" on port "+port, "service:"+port
		if s.Container != "" {
			label += " in " + s.Container
			ref += ":" + s.Container
		}
		if s.site != "" {
			label += " for " + s.site
			ref += ":" + s.site
		}
		b.AddTLS(s.TLS, subject.TLSMode{RefPart: ref, Label: label})
		b.AddNotes(labelled(label, s.TLS.Notes), labelled(label, s.TLS.Problems))
	}
}

// labelled says which service each note or problem is about.
func labelled(label string, lines []string) []string {
	result := []string{}
	for _, line := range lines {
		result = append(result, label+": "+line)
	}
	return result
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionTLS }
