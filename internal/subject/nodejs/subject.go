// Package nodejs is the subject (see package subject) of the options that running
// Node.js programs were given, in NODE_OPTIONS or on their command line. Node.js's own TLS library is one of the
// libraries, and a configuration file for it one of OpenSSL's settings; here is the
// option that switches TLS 1.3 off, and ML-KEM with it, for a program that does not
// choose its own versions.
//
// Tried with Node.js 22.22.1 and 24.24.0, as a server and as a client:
//
//   - "--tls-max-v1.2" leaves TLS 1.2 as the highest;
//   - "--tls-max-v1.3" as well undoes it, whichever comes first, and so does
//     "--no-tls-max-v1.2" after it;
//   - a value changes nothing: "--tls-max-v1.2=false" is the same;
//   - "--tls-cipher-list" changes nothing here, even without a TLS 1.3 suite.
//
// The command line has the same options, which count after those of NODE_OPTIONS.
package nodejs

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/nodereport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "nodejs"

// Subject holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Started   = Subject{}
	_ subject.Described = Subject{}
)

// onlyTLS12 is the option, and what it is kept under in a process's settings. onCommandLine
// is added to it there if the command line has it.
const (
	onlyTLS12     = "--tls-max-v1.2"
	onCommandLine = " on the command line"
)

// StartSettings asks Node.js programs for their options. Of those, which can name
// files and more, only that one is kept.
func (Subject) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{{Name: onlyTLS12, Variables: []string{processreport.NodeOptionsVariable}, Arguments: true, InContainers: true,
		UsedBy: processreport.Program.IsNode,
		Value: func(start processreport.Start) string {
			variable := processreport.NodeOptions(start.Variables[processreport.NodeOptionsVariable])
			option := versionOption(append(slices.Clone(variable), processreport.NodeArguments(start.Arguments)...))
			if option != "" && versionOption(variable) == "" {
				option += onCommandLine
			}
			return option
		}}}
}

// versionOption gives onlyTLS12 if these options leave it in force, or "".
func versionOption(options []string) string {
	only12, allows13 := false, false
	for _, option := range options {
		name, _, _ := strings.Cut(option, "=") // Node.js takes no notice of "=false"
		switch name {
		case onlyTLS12:
			only12 = true
		case "--no-tls-max-v1.2":
			only12 = false
		case "--tls-max-v1.3":
			allows13 = true
		case "--no-tls-max-v1.3":
			allows13 = false
		}
	}
	if only12 && !allows13 {
		return onlyTLS12
	}
	return ""
}

// MarkStarted puts the programs with the option in the report, each file once.
func (Subject) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	unread := false
	add := func(container string, processes []processreport.Process) {
		for _, process := range processes {
			option, commandLine := strings.CutSuffix(process.Settings[onlyTLS12], onCommandLine)
			found := nodereport.Program{Path: process.Program, Container: container, Option: option, OnCommandLine: commandLine}
			if option != "" && !slices.Contains(report.NodePrograms, found) {
				report.NodePrograms = append(report.NodePrograms, found)
			}
			unread = unread || process.EnvironmentUnread && processreport.Program{Name: process.FileName()}.IsNode()
		}
	}
	add("", started.Processes())
	for _, container := range started.Containers {
		add(container.Name, container.Result.Processes)
	}
	if !unread {
		return nil
	}
	return []string{"`" + processreport.NodeOptionsVariable + "`"}
}

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return len(report.NodePrograms) > 0 }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives a part for each program.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []hostreport.PQPart{}
	for _, p := range report.NodePrograms {
		what := "Node.js options"
		if p.Container != "" {
			what += " in " + p.Container
		}
		where := "in `NODE_OPTIONS`"
		if p.OnCommandLine {
			where = "on its command line"
		}
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "Node.js options", What: what, Path: p.Path, Item: p.Container,
			PostQuantum: hostreport.ReadyNo,
			Why: "started with `" + p.Option + "` " + where + ", which switches TLS 1.3 off, which post-quantum key exchange needs, for programs that do not set their own" +
				subject.ToFix(report.Trust, "take it out")})
	}
	return subject.OfKind(hostreport.KindSetting, subject.Settings(parts))
}

// Shown says no findings are its own.
func (Subject) Shown() subject.Shown { return subject.Shown{} }

// Judge has nothing to classify.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: the programs are rows of the Settings table.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds no component: see MachineProperties.
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// MachineProperties gives a property of the machine for each program.
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, p := range report.NodePrograms {
		text := p.Path + ": " + p.Option
		if p.Container != "" {
			text += " in " + p.Container
		}
		properties = append(properties, subject.Property{Name: "clavesight:node-run-option", Value: text})
	}
	return properties
}
