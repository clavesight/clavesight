package policy

// This file lets a subject (package subject) use the policy without
// importing it: Policy meets subject.Classifier through its own Classify
// and ClassifyAs, and the two small types below meet subject.Findings by
// recording into the policy's own lists.

// subjectFindings is subject.Findings for a network report: it records
// into the findings of the protocol being judged.
type subjectFindings struct{ f *findings }

func (s subjectFindings) Judge(part, item string, verdict Verdict) { s.f.judge(part, item, verdict) }
func (s subjectFindings) Note(category, name string, verdict Verdict) {
	s.f.note(category, name, verdict)
}

// NoteLine adds a line to the non-compliant list as it is given.
func (s subjectFindings) NoteLine(category, name, line string) {
	s.f.noteKind(category)
	s.f.nonCompliant = append(s.f.nonCompliant, finding{category: category, name: name, line: line})
}

// hostSubjectFindings is subject.Findings for the host report: its
// summary lists are made of items with their problems (see itemList), and
// a subject's note is an item whose name is "category: name". Everything is
// recorded twice: with the whole machine's, and with the subject's own.
type hostSubjectFindings struct{ all, own *hostFindings }

func (s hostSubjectFindings) Judge(part, item string, verdict Verdict) {
	s.all.judge(part, item, verdict)
	s.own.judge(part, item, verdict)
}
func (s hostSubjectFindings) NoteAbout(item, problem string, verdict Verdict) {
	s.all.noteAbout(item, problem, verdict)
	s.own.noteAbout(item, problem, verdict)
}
func (s hostSubjectFindings) NoteItem(item string, verdict Verdict) {
	s.NoteAbout(item, "", verdict)
}
func (s hostSubjectFindings) Note(category, name string, verdict Verdict) {
	s.NoteItem(category+": "+name, verdict)
}
