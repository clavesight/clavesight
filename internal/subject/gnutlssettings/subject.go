// Package gnutlssettings is the subject (see package subject) of the settings files that
// running programs gave GnuTLS in place of the system's own (GNUTLS_SYSTEM_PRIORITY_FILE).
// Reading them is package collectors/gnutlssettings. Here a file that leaves
// post-quantum key exchange out is a part of the TLS answer, and each other file a row
// of the Settings table. The system's own file, and that of an image or a
// container, decides the answer of the library itself (package libraries).
package gnutlssettings

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
)

// Name is the subject's name.
const Name = "gnutls-settings"

// ConfigVariable is the environment variable that names a settings file, and what its
// value is kept under when a program's settings are read.
const ConfigVariable = "GNUTLS_SYSTEM_PRIORITY_FILE"

// partCipher names the verdicts on cipher suites in the report's verdicts.
const partCipher = "gnutls_setting_cipher"

// Subject holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
	_ subject.Showing = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool {
	return report.GnuTLSConfig != nil || len(report.RunningGnuTLSConfigs) > 0 || len(report.ContainerGnuTLSConfigs) > 0
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives a part for each file that leaves post-quantum key exchange out.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.RunningGnuTLSConfigs {
		if why := leavesOut(c); why != "" {
			parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "GnuTLS settings", What: rowName(c), Path: c.Path, Item: c.Container,
				PostQuantum: hostreport.ReadyNo, Why: "named by `" + ConfigVariable + "`: " + why})
		}
	}
	return subject.OfKind(hostreport.KindSetting, subject.Settings(parts))
}

// leavesOut says why programs with this file offer no post-quantum key exchange, "" if
// they do, or if the file could not be read.
func leavesOut(c gnutlsreport.Config) string {
	answer := gnutlsrules.File(c.Settings, c.SystemDefault)
	if !c.Read || answer.Offers {
		return ""
	}
	return answer.Reason()
}

// Rows gives a row for each other file.
func (Subject) Rows(report *hostreport.Report, _ *judgement.Report, _ subject.Drawing) subject.TableRows {
	rows := []subject.ExtraRow{}
	for _, c := range report.RunningGnuTLSConfigs {
		if leavesOut(c) != "" {
			continue
		}
		reason := "named by `" + ConfigVariable + "`: asks for ML-KEM"
		if !c.Read {
			reason = "named by `" + ConfigVariable + "`, and could not be read"
		}
		rows = append(rows, subject.ExtraRow{Name: rowName(c), Kind: hostreport.KindSetting, Reason: reason, Path: c.Path, Item: c.Container})
	}
	return subject.TableRows{Extra: rows}
}

// rowName names the programs a file was given to, the first few of them, and the
// container they are in.
func rowName(c gnutlsreport.Config) string {
	names := c.Programs
	if len(names) > 3 {
		names = append(names[:3:3], "others")
	}
	return "GnuTLS settings of " + strings.Join(names, ", ") + inContainer(c.Container)
}

// inContainer is " in Docker container web" for a file there.
func inContainer(container string) string {
	if container == "" {
		return ""
	}
	return " in " + container
}

// Shown says no findings are its own.
func (Subject) Shown() subject.Shown { return subject.Shown{} }

// Judge classifies the cipher suites that the files allow for programs that make no choice
// of their own, where a file says something about them. The file of a crypto policy is left
// out: the policy is judged by itself.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	judge := func(file, container string, settings []string, systemDefault bool) {
		setting, allowed := gnutlsrules.FileCiphers(settings, systemDefault)
		cipherlists.Judge(cipherlists.OfGnuTLS(allowed), partCipher, "GnuTLS setting `"+setting+"` in "+file+inContainer(container), c, f)
	}
	if own := report.GnuTLSConfig; own != nil && !own.SystemDefault {
		judge(own.Path, "", own.Settings, false)
	}
	for _, one := range report.RunningGnuTLSConfigs {
		judge(one.Path, one.Container, one.Settings, one.SystemDefault)
	}
	for _, one := range report.ContainerGnuTLSConfigs {
		if !one.SystemDefault {
			judge(one.Path, one.Container, one.Settings, false)
		}
	}
}

// Draw writes nothing: the files are rows of the Settings table.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds no component: the files are properties of the machine
// (MachineProperties).
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// MachineProperties gives a property of the machine for each file.
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	if c := report.GnuTLSConfig; c != nil {
		properties = append(properties, subject.Property{Name: "clavesight:gnutls-config", Value: strings.Join(append([]string{c.Path}, c.Settings...), "; ")})
	}
	for _, c := range report.ContainerGnuTLSConfigs {
		properties = append(properties, subject.Property{Name: "clavesight:gnutls-container-config",
			Value: strings.Join(append([]string{c.Path + inContainer(c.Container)}, c.Settings...), "; ")})
	}
	for _, c := range report.RunningGnuTLSConfigs {
		text := c.Path + ": used by " + strings.Join(c.Programs, ", ") + inContainer(c.Container)
		if why := leavesOut(c); why != "" {
			text += "; " + why
		}
		properties = append(properties, subject.Property{Name: "clavesight:gnutls-run-config", Value: text})
	}
	return properties
}
