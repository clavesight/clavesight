package subject

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// Classifier is the policy, as a subject sees it: it asks how one thing is
// judged, and gets a verdict. The policy decides by its rules; the subject
// never sees them.
type Classifier interface {
	// Classify judges one algorithm or protocol of a protocol ("pptp",
	// "ike", "ssh" ...), by its name and the primitives it is made of.
	Classify(protocol, name string, primitives []string) judgement.Verdict

	// ClassifyAs is Classify for an algorithm with a use ("key_exchange",
	// "end_entity" ...), when the policy has different rules for each use.
	ClassifyAs(protocol, use, name string, primitives []string) judgement.Verdict
}

// Findings is where a subject records what it found, as the policy
// collects it into the report's verdicts and summary lists.
type Findings interface {
	// Judge records the verdict on one item: part is the fixed name of the
	// list the item is in (the report package's Part constants), and item
	// is the item's identity in the facts. The writers find the verdict
	// again with the same two names.
	Judge(part, item string, verdict judgement.Verdict)

	// Note adds the verdict to the summary lists of the report (Compliant,
	// NonCompliant, NotCovered) as "category: name (reason)". An item that
	// needs no attention is not listed.
	Note(category, name string, verdict judgement.Verdict)
}

// Drawing is what a subject draws a report with. The implementation (in
// `output`) is the same for plain text, Markdown and a web page, so a
// subject never sees which: it asks for a heading, a table or a line, and
// the layout rules in `output` decide how each looks.
//
// # What belongs here, and what does not
//
// A method is here only when the format changes how the thing looks. That
// gives three groups, and no others:
//
//   - Text: the pieces a section is made of (headings, tables, lines).
//   - Standard blocks: the pieces every report has in the same place (the
//     summary lines, the findings, the notes and problems), whose look is
//     output's decision.
//   - Wording: how a verdict or an answer is written in a table cell,
//     which differs by format (marks in a web page, words in plain text).
//
// Anything built from these, such as a table of algorithms with their
// verdicts, is not a method: it is a function in package layout, written
// once on top of Drawing and shared by every subject. So Drawing does not
// grow with the number of subjects, only when a new kind of output is
// needed, and a subject's layout is never copied from another's.
type Drawing interface {
	// Section starts a section of a server's report, with the sentence
	// saying what it covers. Heading starts a section of a host report,
	// Subheading a part of one, and Explain writes the sentence under a
	// heading that says what it is about, for a reader new to the subject.
	Section(title, sentence string)
	Heading(title string)
	Subheading(title string)
	Explain(sentence string)

	// Table writes rows of two columns, a name and a value, indented by
	// that many spaces in plain text. HeadedTable is a table whose first
	// row is the column names. NamedTable writes rows of several columns
	// under the given column names.
	Table(indent int, rows [][]string)
	HeadedTable(indent int, rows [][]string)
	NamedTable(indent int, names []string, rows [][]string)

	// Line writes one line of text. Label introduces the table or list
	// below it. Note writes a line that explains the report rather than
	// reports a finding (grey on a web page), indented like a table in
	// plain text (NoteAt: by that many spaces). Bullet writes one bullet
	// point.
	Line(indent int, text string)
	Label(indent int, text string)
	Note(text string)
	NoteAt(indent int, text string)
	Bullet(text string)

	// Summary writes the two lines at the top of a server's report, and
	// Findings the policy's summary lists below them with the scan's own
	// problems. Notes writes the scan's notes together with the policy's
	// (v's), and Problems the scan's problems, as the lists at the end.
	Summary(s Summary)
	Findings(v *judgement.Report, problems []string)
	Notes(notes []string, v *judgement.Report)
	Problems(problems []string)

	// VerdictSuffix is the text added after a value to show its verdict
	// ("RSA 2048 bits [acceptable]"), and VerdictCell what goes in a
	// verdict column; both are empty if the item was not judged.
	// NotAssessed is what stands in a verdict column for something the
	// policy did not judge. RootVerdict shows a root key's verdict with the
	// reason only when it needs attention, and PolicyColumn a host row's
	// verdict with what else the program allows that the policy does not.
	VerdictSuffix(v judgement.Verdict) string
	VerdictCell(v judgement.Verdict) string
	NotAssessed(reason string) string
	RootVerdict(v judgement.Verdict) string
	PolicyColumn(v judgement.Verdict, also []string) string

	// AnswerText turns a readiness answer into words. YesNo writes a true
	// or false as "yes" or "no", and NoneIfEmpty an empty value as
	// "(none)": every report writes them the same way. AlgorithmColumns
	// are the column names of a table of algorithms and their verdicts.
	AnswerText(answer string) string
	YesNo(value bool) string
	NoneIfEmpty(value string) string
	AlgorithmColumns() []string
}

// CBOM is what a subject builds the Cryptography Bill of Materials with.
// It describes what the subject found in its own words; the CBOM package
// turns that into CycloneDX components, so a subject knows nothing of the
// CycloneDX format.
type CBOM interface {
	// AddProtocol adds a component for a protocol, or for one connection
	// of it, that was found.
	AddProtocol(p ProtocolComponent)

	// AddNotes adds the scan's notes and problems, which the CBOM keeps
	// among its own properties.
	AddNotes(notes, problems []string)
}

// ProtocolComponent describes one protocol, or one connection using it,
// for the CBOM.
type ProtocolComponent struct {
	// Ref is the component's unique name in the CBOM ("protocol:pptp"),
	// Name what it is called and Description what it says about itself.
	Ref, Name, Description string

	// Kind is the protocol's type in the CBOM: "ike" for IKE and IPsec,
	// "other" for a protocol the CBOM has no type for.
	Kind string

	// Version is the protocol's version ("2" for IKEv2).
	Version string

	// Properties are facts about it that the CBOM has no field for, kept
	// as name and value pairs so nothing found is lost. Names start with
	// "clavesight:".
	Properties []Property

	// IKEKeyExchange are the IKE key exchanges it allows, with their IANA
	// numbers; the CBOM lists them as the transform types of IKEv2 and
	// adds a component for each algorithm. KeyExchange are other key
	// exchanges it allows (WireGuard's X25519), as algorithm components.
	IKEKeyExchange []ikereport.AlgorithmReport
	KeyExchange    []Algorithm
}

// Property is a name and a value in a CBOM component.
type Property struct {
	Name, Value string
}

// Algorithm is an algorithm a protocol allows, by name and the
// primitives (the building blocks the policy knows) it is made of.
type Algorithm struct {
	// Ref is its unique name in the CBOM. Leave it empty to have it made
	// from the name ("algorithm:" and the name).
	Ref        string
	Name       string
	Primitives []string
}
