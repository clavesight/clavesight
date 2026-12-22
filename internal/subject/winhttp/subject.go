// Package winhttp is the WinHTTP subject (see package subject): the
// protocol setting of WinHTTP, the Windows library that many installers,
// updaters, services and PowerShell scripts use for HTTPS. By default it
// lets Windows choose the TLS versions; if DefaultSecureProtocols is set,
// it limits them to the ones listed, and a list without TLS 1.3 means those
// programs never reach ML-KEM, whatever SChannel allows.
//
// Everything about it is here: reading the registry (reader.go), and putting
// it in the report with its notes and readiness parts (this file). It has no section of its own in the report: what it finds is a
// reason in the machine's TLS answer and a note.
package winhttp

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "winhttp"

// Subject is WinHTTP's setting as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer, which
// is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return len(report.WinHTTP) > 0 }

// Collect reads WinHTTP's protocol setting, and says what a list without
// TLS 1.3 means. On other systems than Windows there is nothing.
func (Subject) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	is64 := report.Machine.Architecture != "386" || libfiles.Uses32BitView()
	record(report, readSystem(is64))
}

// record puts the settings in the report, with a note on each that keeps
// TLS 1.3 out. It is apart from Collect so that any system can test it.
func record(report *hostreport.Report, settings []Setting) {
	for _, s := range settings {
		report.WinHTTP = append(report.WinHTTP, windowsreport.WinHTTPSetting{Programs: s.Programs, Protocols: s.Versions(), AllowsTLS13: s.AllowsTLS13()})
		if !s.AllowsTLS13() {
			report.Notes = append(report.Notes, "WinHTTP: DefaultSecureProtocols limits "+s.Programs+" programs that use WinHTTP (installers, updaters, services, scripts) to "+
				s.String()+", so they never use TLS 1.3 or ML-KEM, whatever SChannel allows.")
		}
	}
}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives WinHTTP's entries in the readiness summary: only a setting
// that keeps TLS 1.3 out is listed, as SChannel has its own entry.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, s := range report.WinHTTP {
		if !s.AllowsTLS13 {
			parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "WinHTTP", What: "WinHTTP (" + s.Programs + " programs)", PostQuantum: hostreport.ReadyNo, BySettings: true,
				Why: "DefaultSecureProtocols allows only " + strings.Join(s.Protocols, ", ") + ", so they do not use TLS 1.3"})
		}
	}
	return subject.Settings(parts)
}

// Judge does nothing: the setting has no rule of its own.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: WinHTTP has no section in the report.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds nothing: WinHTTP's setting is not in the CBOM.
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}
