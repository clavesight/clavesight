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
type Drawing interface {
	// Section starts a section of a server's report, with the sentence
	// saying what it covers.
	Section(title, sentence string)

	// Heading starts a section of a host report, and Subheading a part of
	// one; Explain writes the sentence under a heading that says what it
	// is about, for a reader new to the subject.
	Heading(title string)
	Subheading(title string)
	Explain(sentence string)

	// Table writes rows of two columns, a name and a value, indented by
	// that many spaces in plain text. NamedTable writes rows of several
	// columns under the given column names. Line writes one line of text.
	Table(indent int, rows [][]string)
	NamedTable(indent int, names []string, rows [][]string)
	Line(indent int, text string)

	// Summary writes the two lines at the top of a server's report, and
	// Findings the policy's summary lists below them and the scan's own
	// problems.
	Summary(s Summary)
	Findings(v *judgement.Report, problems []string)

	// Notes writes the scan's notes together with the policy's (v's), and
	// Problems the scan's problems, as the lists at the end of a report.
	Notes(notes []string, v *judgement.Report)
	Problems(problems []string)

	// VerdictSuffix is the text added after a value to show its verdict,
	// and VerdictCell what goes in a verdict column (both empty if the
	// item was not judged). AnswerText turns a readiness answer into words.
	VerdictSuffix(v judgement.Verdict) string
	VerdictCell(v judgement.Verdict) string
	AnswerText(answer string) string

	// YesNo writes a true or false as "yes" or "no", and NoneIfEmpty an
	// empty value as "(none)": every report writes them the same way.
	YesNo(value bool) string
	NoneIfEmpty(value string) string

	// AlgorithmColumns are the column names for a table of algorithms and
	// their verdicts.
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
	Name       string
	Primitives []string
}
