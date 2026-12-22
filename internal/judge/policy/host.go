package policy

// This file judges a host report: what the host scan found on one machine.
// It uses the same protocol names as the network reports for the crypto
// policy's algorithms ("tls", "ssh"), so they are judged exactly alike.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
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
	notJudged    itemList
	trust        judgement.Trust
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

type findingProblem struct {
	what    string
	verdict Verdict
}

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
	f.quantum = f.quantum || saysQuantum(verdict)
	switch verdict.Classification {
	case NonCompliant:
		f.nonCompliant.add(item, problem, verdict)
	case NotCovered:
		f.notCovered.add(item, problem, verdict)
	case NotJudged:
		f.notJudged.add(item, problem, verdict)
	}
}

// add puts a problem under its item, starting the item if it is new.
func (list *itemList) add(item, problem string, verdict Verdict) {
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
		entry.reason = verdict.Reason()
		return
	}
	entry.problems = append(entry.problems, findingProblem{problem, verdict})
}

// lines writes each item as one line: the item, its own reason in brackets,
// then its problems after a colon, separated by semicolons. When every
// problem starts with the same word ("allows"), it is written once.
func (list *itemList) lines() []string {
	out := []string{}
	for _, entry := range list.weakFirst() {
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
				if quantumOnly(problem.verdict) {
					quantum = append(quantum, part)
					continue
				}
				if reason := problem.verdict.Reason(); reason != "" {
					part += " (" + reason + ")"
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

// weakFirst gives the items in the order found, except that those with
// something weak today come before those that fail only because of a future
// quantum computer (see nonCompliantLines).
func (list *itemList) weakFirst() []*findingItem {
	weak, future := []*findingItem{}, []*findingItem{}
	for _, entry := range list.items {
		if len(entry.problems) > 0 && !slices.ContainsFunc(entry.problems, func(p findingProblem) bool { return !futureOnly(p.verdict) }) {
			future = append(future, entry)
		} else {
			weak = append(weak, entry)
		}
	}
	return append(weak, future...)
}

// quantumOnly says whether a reason is only "quantum-vulnerable", for one
// or more primitives ("ECDSA, P-256: quantum-vulnerable").
func quantumOnly(verdict Verdict) bool {
	if len(verdict.Reasons) == 0 {
		return false
	}
	for _, reason := range verdict.Reasons {
		if reason.Text != QuantumReason {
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
	f := &hostFindings{trust: p.trust, judged: &judgement.Report{Policy: p.Info(), Subjects: map[string]*judgement.Report{}}}

	p.judgeFinders(report, f)
	p.judgeSubjects(report, f)

	return f.finish()
}

// finish fills in the judgement's summary lists and notes, and returns it.
func (f *hostFindings) finish() *judgement.Report {
	f.judged.NonCompliant, f.judged.NotCovered = f.nonCompliant.lines(), f.notCovered.lines()
	f.judged.NotJudged = f.notJudged.lines()
	if f.quantum {
		f.judged.Notes = []string{quantumNote(f.trust)}
	}
	return f.judged
}

// subject lets one subject judge, recording what it says with the machine's
// verdicts and again on its own, under its name.
func (f *hostFindings) subject(name string, judge func(subject.HostFindings)) {
	own := &hostFindings{trust: f.trust, judged: &judgement.Report{}}
	judge(hostSubjectFindings{f, own})
	if len(own.judged.Items) > 0 || len(own.nonCompliant.items) > 0 || len(own.notCovered.items) > 0 || len(own.notJudged.items) > 0 {
		f.judged.Subjects[name] = own.finish()
	}
}

// judgeFinders lets each kind of thing the disk search finds (package
// subject, Finder) judge its own items, where the machine's findings have
// always had them: after the .NET programs'.
func (p *Policy) judgeFinders(report *hostreport.Report, f *hostFindings) {
	for _, finder := range p.subjects.Finders {
		if finder.Present(report) {
			f.subject(finder.Name(), func(findings subject.HostFindings) { finder.Judge(report, p, findings) })
		}
	}
}

// judgeSubjects lets each subject (package subject) judge its own part of
// the machine's report, where the machine's findings come in order after the
// SSH client's.
func (p *Policy) judgeSubjects(report *hostreport.Report, f *hostFindings) {
	for _, s := range p.subjects.Hosts {
		if s.Present(report) {
			f.subject(s.Name(), func(findings subject.HostFindings) { s.Judge(report, p, findings) })
		}
	}
}
