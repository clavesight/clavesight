// Package opensslrun is the subject (see package subject) of the OpenSSL
// configuration files that running programs were started with: the variable
// OPENSSL_CONF names one in place of openssl.cnf. The host scan reads the
// files; here they are rows of the Settings table, and one that rules out
// post-quantum key exchange is a part of the TLS answer.
package opensslrun

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "openssl-run"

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
	return len(report.RunningOpenSSLConfigs) > 0
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// StackKind says these parts are settings (see subject.Kinded).
func (Subject) StackKind() string { return hostreport.KindSetting }

// Stacks gives a part for each file that rules post-quantum key exchange out.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.RunningOpenSSLConfigs {
		if c.Restriction != "" {
			parts = append(parts, hostreport.PQPart{Protocol: "TLS", What: rowName(c), Path: c.Path,
				PostQuantum: hostreport.ReadyNo, Why: "named by `OPENSSL_CONF`: " + c.Restriction})
		}
	}
	return subject.Settings(parts)
}

// ExtraRows gives a row for each other file.
func (Subject) ExtraRows(report *hostreport.Report) []subject.ExtraRow {
	rows := []subject.ExtraRow{}
	for _, c := range report.RunningOpenSSLConfigs {
		if c.Restriction != "" {
			continue
		}
		reason := "named by `OPENSSL_CONF`: nothing seen that holds it back"
		switch {
		case !c.Read:
			reason = "named by `OPENSSL_CONF`, and could not be read"
		case len(c.Settings) > 0:
			reason += " (" + strings.Join(c.Settings, "; ") + ")"
		}
		if c.Read && !c.UsesCryptoPolicy && report.CryptoPolicy != nil {
			reason += ". It does not bring in the system's crypto policy"
		}
		rows = append(rows, subject.ExtraRow{Name: rowName(c), Kind: hostreport.KindSetting, Reason: reason, Path: c.Path})
	}
	return rows
}

// rowName names the programs a file was given to, the first few of them.
func rowName(c hostreport.RunningOpenSSLConfig) string {
	names := c.Programs
	if len(names) > 3 {
		names = append(names[:3:3], "others")
	}
	return "OpenSSL configuration of " + strings.Join(names, ", ")
}

// Shown says no findings are its own.
func (Subject) Shown() subject.Shown { return subject.Shown{} }

// Judge has nothing to classify.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: the files are rows of the Settings table.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds no component: the files are properties of the machine
// (MachineProperties).
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// MachineProperties gives a property of the machine for each file.
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, c := range report.RunningOpenSSLConfigs {
		text := c.Path + ": used by " + strings.Join(c.Programs, ", ")
		if c.Restriction != "" {
			text += "; " + c.Restriction
		}
		properties = append(properties, subject.Property{Name: "clavesight:openssl-run-config", Value: text})
	}
	return properties
}

// Collect reads nothing: the files are those the running programs name, so
// the host scan reads them once it has the programs.
func (Subject) Collect(*hostreport.Report, string, subject.Workspace) {}
