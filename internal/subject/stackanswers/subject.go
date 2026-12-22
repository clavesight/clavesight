// Package stackanswers holds the two readiness answers that no one subject
// owns: TLS and SSH (see package subject).
//
// The parts of those answers come from many subjects: the libraries, the Java
// installations, the programs written in Go or .NET, SChannel, WinHTTP and
// the OpenSSH server and client (see subject.Stacked). Each of those gives
// its parts the Protocol "TLS" or "SSH". What is left to say once, and
// here, is the answer they make up: that it is about traffic recorded today
// and read later (HarvestNow), and that its parts come from the stacks
// found (FromStacks), so the summary line, the overall answer, the fixes
// and the readiness report treat it as they treat VPN's, which a subject
// declares in the same way.
//
// The subjects hold nothing, find nothing and draw nothing.
package stackanswers

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// The subjects' names.
const (
	TLSName = "tls-stacks"
	SSHName = "ssh-stacks"
)

// answer is the part of a subject that is the same for TLS and SSH: it has
// nothing in the report (Present is always false), so nothing else of the
// Host interface is ever called.
type answer struct{ protocol string }

// Present is false: the stacks' parts are in the report as parts of the
// subjects that find them.
func (answer) Present(*hostreport.Report) bool { return false }

func (answer) Collect(*hostreport.Report, string, *subject.Workspace) {}

func (answer) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Readiness gives no parts: the stacks' subjects give them.
func (answer) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

func (answer) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {}

func (answer) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// ReadinessAnswer is the answer the stacks' parts make up.
func (a answer) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: a.protocol, Label: a.protocol, HarvestNow: true, FromStacks: true}
}

// TLS is the TLS answer as a subject.
type TLS struct{ answer }

// SSH is the SSH answer as a subject.
type SSH struct{ answer }

// NewTLS and NewSSH make the subjects (their Protocol is the one thing in
// them).
func NewTLS() TLS { return TLS{answer{hostreport.AnswerTLS}} }
func NewSSH() SSH { return SSH{answer{hostreport.AnswerSSH}} }

func (TLS) Name() string { return TLSName }
func (SSH) Name() string { return SSHName }

var (
	_ subject.Host = TLS{}
	_ subject.Host = SSH{}
)
