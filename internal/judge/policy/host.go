package policy

// This file judges a host report: what the host scan found on one machine.
// It uses the same protocol names as the network reports for the crypto
// policy's algorithms ("tls", "ssh"), so they are judged exactly alike.

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// hostFindings collects the summary lists. Everything found about one item
// (a Java installation, a Go program, the crypto policy, SChannel) becomes
// one line, so a machine with many old programs gets one line per program,
// not one per setting:
//
//	Java 17.0.19 (/usr/lib/jvm/java-17) (Java-9-to-23: no ML-KEM ...): allows
//	Diffie-Hellman groups under 2048 bits (FFDH-1024: ...); allows SHA-1 ...
type hostFindings struct {
	// judged is the judgement being made: each verdict, by part and item.
	judged *judgement.Report

	nonCompliant itemList
	notCovered   itemList
	quantum      bool // a verdict gave QuantumReason
}

// itemList is one summary list, kept in the order the items were first
// met.
type itemList struct {
	items []*findingItem
	at    map[string]*findingItem
}

// findingItem is everything one item needs attention for: its own
// verdict's reason, if it has one, and each problem with its reason.
type findingItem struct {
	name     string
	reason   string // the item's own verdict (for example its version)
	problems []findingProblem
}

type findingProblem struct{ what, reason string }

// judge records a verdict in the judgement, by the part and item it is
// about (see package judgement).
func (f *hostFindings) judge(part, item string, verdict Verdict) {
	f.judged.Add(part, item, verdict)
}

// note records the verdict on an item as a whole (a library, a key), if
// it needs attention.
func (f *hostFindings) note(item string, verdict Verdict) {
	f.noteAbout(item, "", verdict)
}

// noteAbout records a verdict on one thing about an item (a setting it
// allows), if it needs attention. An empty problem means the item itself.
func (f *hostFindings) noteAbout(item, problem string, verdict Verdict) {
	if strings.Contains(verdict.Reason, QuantumReason) {
		f.quantum = true
	}
	switch verdict.Classification {
	case NonCompliant:
		f.nonCompliant.add(item, problem, verdict.Reason)
	case Unclassified:
		f.notCovered.add(item, problem, verdict.Reason)
	}
}

// add puts a problem under its item, starting the item if it is new.
func (list *itemList) add(item, problem, reason string) {
	if list.at == nil {
		list.at = map[string]*findingItem{}
	}
	entry := list.at[item]
	if entry == nil {
		entry = &findingItem{name: item}
		list.at[item] = entry
		list.items = append(list.items, entry)
	}
	if problem == "" {
		entry.reason = reason
		return
	}
	entry.problems = append(entry.problems, findingProblem{problem, reason})
}

// lines writes each item as one line: the item, its own reason in brackets,
// then its problems after a colon, separated by semicolons. When every
// problem starts with the same word ("allows"), it is written once.
func (list *itemList) lines() []string {
	out := []string{}
	for _, entry := range list.items {
		line := entry.name
		if entry.reason != "" {
			line += " (" + entry.reason + ")"
		}
		if len(entry.problems) > 0 {
			verb := commonFirstWord(entry.problems)
			// Problems that fail only because they are classical public-key
			// cryptography share one reason, so they are named together at
			// the end, as in the server reports' summary.
			parts, quantum := []string{}, []string{}
			for _, problem := range entry.problems {
				part := strings.TrimPrefix(problem.what, verb)
				if quantumOnly(problem.reason) {
					quantum = append(quantum, part)
					continue
				}
				if problem.reason != "" {
					part += " (" + problem.reason + ")"
				}
				parts = append(parts, part)
			}
			if len(quantum) > 0 {
				parts = append(parts, strings.Join(quantum, ", ")+" ("+QuantumReason+")")
			}
			line += ": " + verb + strings.Join(parts, "; ")
		}
		out = append(out, line)
	}
	return out
}

// quantumOnly says whether a reason is only "quantum-vulnerable", for one
// or more primitives ("ECDSA, P-256: quantum-vulnerable").
func quantumOnly(reason string) bool {
	if reason == "" {
		return false
	}
	for _, part := range strings.Split(reason, "; ") {
		if !strings.HasSuffix(part, ": "+QuantumReason) {
			return false
		}
	}
	return true
}

// commonFirstWord is the first word and its space ("allows ") when every
// problem starts with it, and more than one problem does; otherwise "".
func commonFirstWord(problems []findingProblem) string {
	if len(problems) < 2 {
		return ""
	}
	first, _, found := strings.Cut(problems[0].what, " ")
	if !found {
		return ""
	}
	for _, problem := range problems[1:] {
		if !strings.HasPrefix(problem.what, first+" ") {
			return ""
		}
	}
	return first + " "
}

// The names of the items in the findings that are libraries and programs,
// which the host report shows in its CRYPTOGRAPHY FOUND table instead of
// among the findings (output/hostfound.go). Both use these, so they agree.

// JudgeHost judges a host report, and returns the verdicts; it does not
// change the report. The order of the calls below is the order of the
// findings.
func (p *Policy) JudgeHost(report *hostreport.Report) *judgement.Report {
	f := &hostFindings{judged: &judgement.Report{Policy: p.Info()}}

	p.classifyJava(report, f)
	p.judgeFinders(report, f)
	p.judgeSubjects(report, f)

	f.judged.NonCompliant, f.judged.NotCovered = f.nonCompliant.lines(), f.notCovered.lines()
	if f.quantum {
		f.judged.Notes = []string{QuantumNote}
	}
	return f.judged
}

// classifyJava classifies each Java installation.
func (p *Policy) classifyJava(report *hostreport.Report, f *hostFindings) {
	// Java: the version, and every weakness its settings do not fully
	// refuse.
	for i := range report.Java {
		j := &report.Java[i]
		where := hostreport.JavaItem(*j)
		if len(j.Primitives) > 0 {
			verdict := p.Classify(ProtocolHost, "Java", j.Primitives)
			f.judge(hostreport.PartJava, j.Path, verdict)
			f.note(where, verdict)
		}
		for k := range j.Checks {
			check := &j.Checks[k]
			if check.Status == "disabled" {
				continue
			}
			verdict := p.Classify(ProtocolHost, check.Name, check.Primitives)
			f.judge(hostreport.PartJavaCheck, hostreport.CheckItem(j.Path, check.Name), verdict)
			what := "allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.noteAbout(where, what, verdict)
		}
	}
}

// judgeFinders lets each kind of thing the disk search finds (package
// subject, Finder) judge its own items, where the machine's findings have
// always had them: after the .NET programs'.
func (p *Policy) judgeFinders(report *hostreport.Report, f *hostFindings) {
	for _, finder := range list.Finders() {
		if finder.Present(report) {
			finder.Judge(report, p, hostSubjectFindings{f})
		}
	}
}

// judgeSubjects lets each subject (package subject) judge its own part of
// the machine's report, where the machine's findings come in order after the
// SSH client's.
func (p *Policy) judgeSubjects(report *hostreport.Report, f *hostFindings) {
	for _, s := range list.Hosts() {
		if s.Present(report) {
			s.Judge(report, p, hostSubjectFindings{f})
		}
	}
}
