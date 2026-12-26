// Package opensslsettings is the subject (see package subject) of the TLS
// settings in OpenSSL's configuration files: openssl.cnf, and a file a running
// program was started with in its place (OPENSSL_CONF). Reading them is package
// collectors/opensslsettings, and OpenSSL's own are read with the libraries. Here
// a file that rules out post-quantum key exchange is a part of the TLS answer, and
// each other OPENSSL_CONF file a row of the Settings table.
package opensslsettings

import (
	"cmp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "openssl-settings"

// ConfigVariable is the environment variable that names a configuration file, and
// what its value is kept under when a program's settings are read.
const ConfigVariable = "OPENSSL_CONF"

// IncludeVariable is the one that says where the files are that a configuration includes by
// a short name. It is in RunningConfig.NamedBy for a program that reads OpenSSL's usual file.
const IncludeVariable = "OPENSSL_CONF_INCLUDE"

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
	return len(report.RunningOpenSSLConfigs) > 0 || len(report.ContainerOpenSSLConfigs) > 0 ||
		slices.ContainsFunc(report.OpenSSLConfigs, func(c opensslreport.Config) bool { return restricts(c.DefaultSettings) })
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives a part for each file that rules post-quantum key exchange out.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.OpenSSLConfigs {
		if restriction, found := opensslrules.Restricts(c.DefaultSettings); found {
			file := fileWith(restriction.Setting, c.Path, c.IncludedSettings)
			why := restriction.Why
			if file != c.Path {
				why = "included by `" + c.Path + "`: " + why
			}
			parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "OpenSSL configuration", What: "OpenSSL configuration", Path: file,
				PostQuantum: hostreport.ReadyNo, Why: why + ", for programs that do not set their own" + subject.ToFix(report.Trust, "remove the line, or "+restriction.Fix)})
		}
	}
	for _, c := range report.RunningOpenSSLConfigs {
		if restriction, found := opensslrules.Restricts(c.DefaultSettings); found {
			file, how := fileWith(restriction.Setting, c.Path, c.IncludedSettings), howRead(c)+": "
			if file != c.Path {
				how = "included by `" + c.Path + "`, which `" + namedBy(c) + "` names: "
				if c.NamedBy == IncludeVariable {
					how = "included by `" + c.Path + "`, by way of `" + IncludeVariable + "`: "
				}
			}
			parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "OpenSSL configuration", What: rowName(c), Path: file, Item: c.Container,
				PostQuantum: hostreport.ReadyNo, Why: how + restriction.Why})
		}
	}
	parts = append(parts, containerParts(report)...)
	return subject.OfKind(hostreport.KindSetting, subject.Settings(parts))
}

// fileWith gives the file to change for a setting: the configuration itself, or the
// file it includes that has the setting. The last one counts, as it does for OpenSSL.
func fileWith(setting, config string, included []opensslreport.IncludedSetting) string {
	file := config
	for _, one := range included {
		if one.Setting == setting {
			file = one.Path
		}
	}
	return file
}

// restricts says whether settings rule post-quantum key exchange out.
func restricts(defaults []string) bool {
	_, found := opensslrules.Restricts(defaults)
	return found
}

// Rows is what the OpenSSL configuration files add to the software tables.
func (s Subject) Rows(report *hostreport.Report, _ *judgement.Report, _ subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Extra: s.extraRows(report),
	}
}

// extraRows gives a row for each other file.
func (Subject) extraRows(report *hostreport.Report) []subject.ExtraRow {
	rows := []subject.ExtraRow{}
	for _, c := range report.RunningOpenSSLConfigs {
		if restricts(c.DefaultSettings) {
			continue
		}
		reason := howRead(c) + ": nothing seen that holds it back"
		switch {
		case !c.Read:
			reason = howRead(c) + ", and could not be read"
		case len(c.Settings) > 0:
			reason += " (" + strings.Join(c.Settings, "; ") + ")"
			if c.StartsFrom != "" {
				reason += ". This Node.js reads only the part that `" + c.StartsFrom + "` names"
			}
		}
		if c.Read && !c.UsesCryptoPolicy && report.CryptoPolicy != nil && c.Container == "" { // a container has a policy of its own, or none
			reason += ". It does not bring in the system's crypto policy"
		}
		rows = append(rows, subject.ExtraRow{Name: rowName(c), Kind: hostreport.KindSetting, Reason: reason, Path: c.Path, Item: c.Container})
	}
	return rows
}

// rowName names the programs a file was given to, the first few of them, and the
// container they are in.
func rowName(c opensslreport.RunningConfig) string { return configOf(c.Programs, c.Container) }

// namedBy is what told the programs to use the file.
func namedBy(c opensslreport.RunningConfig) string { return cmp.Or(c.NamedBy, ConfigVariable) }

// howRead starts the reason of a row.
func howRead(c opensslreport.RunningConfig) string {
	if c.NamedBy == IncludeVariable {
		return "read with the files that `" + IncludeVariable + "` leads to"
	}
	return "named by `" + namedBy(c) + "`"
}

// configOf is rowName for these programs in a container, "" for none.
func configOf(names []string, container string) string {
	if len(names) > 3 {
		names = append(names[:3:3], "others")
	}
	if len(names) == 0 { // of a container that need not be running
		return "OpenSSL configuration" + inContainer(container)
	}
	return "OpenSSL configuration of " + strings.Join(names, ", ") + inContainer(container)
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

// Judge classifies the cipher suites that the files allow: see ciphers.go.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	judgeCiphers(report, c, f)
}

// Draw writes nothing: the files are rows of the Settings table.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds no component: the files are properties of the machine
// (MachineProperties).
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// MachineProperties gives a property of the machine for each file that a
// running program was told to use (the libraries give openssl.cnf's).
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, c := range report.RunningOpenSSLConfigs {
		text := c.Path + ": used by " + strings.Join(c.Programs, ", ") + inContainer(c.Container)
		if restriction, found := opensslrules.Restricts(c.DefaultSettings); found {
			text += "; " + restriction.Why
		}
		properties = append(properties, subject.Property{Name: "clavesight:openssl-run-config", Value: text})
	}
	return append(properties, containerProperties(report)...)
}
