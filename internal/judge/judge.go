// Package judge is the step between scanning and reporting: it takes a
// report that holds only facts, and works out the answers that go with them.
//
// Scanning gathers facts and knows no policy; drawing shows facts and
// answers and works out neither. A report just scanned and one read back
// from a results file come through here alike, so the two cannot be judged
// differently.
//
// There are two kinds of answer, and they are kept apart on purpose:
//
//   - whether something is ready for post-quantum cryptography (package
//     readiness) is a matter of fact. A policy file cannot change it.
//   - whether something is acceptable (package policy) is a decision, and
//     the policy file is where it is made.
package judge

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject"
)

// Server judges a server's report, with those of the redirect and QUIC scans
// inside it, and keeps the verdicts with each (report.Verdicts).
func Server(pol *policy.Policy, report *netreport.Server) {
	report.Verdicts = pol.JudgeServer(report)
	if report.RedirectScan != nil {
		Server(pol, report.RedirectScan)
	}
	if report.QUICScan != nil {
		Server(pol, report.QUICScan)
	}
}

// Client judges what a client offered, and keeps the verdicts with it.
func Client(pol *policy.Policy, report *netreport.Client) {
	report.Verdicts = pol.JudgeClient(report)
}

// Host works out a machine's readiness and judges it, and keeps both with
// the report (PQReadiness and Verdicts).
func Host(subjects subject.Set, pol *policy.Policy, report *hostreport.Report) {
	readiness.AssessSaved(subjects, report) // first: some verdicts repeat what it says of the software
	report.Verdicts = pol.JudgeHost(report)
}
