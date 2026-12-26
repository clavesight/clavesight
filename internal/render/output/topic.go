package output

// The host report is drawn a topic at a time: TLS, SSH, VPN, platforms,
// certificates, disk and boot (subject.Section). Each topic is a section of
// the report, and what the subjects draw for it, each with a heading of its
// own, is its sub-sections. A topic that has nothing in it is not written at
// all, so its heading is written when the first sub-section is.

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/subject"
)

// topicState is the topic being drawn, if any.
type topicState struct {
	section subject.Section
	drawing bool // a topic is being drawn
	written bool // its own heading has been written

	// Plain text shows how deep a line is by how far it is indented: the
	// topic's heading is at the left margin, a sub-section's two spaces in,
	// a part's four. shift is how far the lines under the current heading
	// are moved right of what the subjects ask for (they ask for the indent
	// of an unnested report), and floor is the least indent they are given
	// before that, so that what follows a part's heading is deeper than it.
	shift, floor int
}

// indented is the indent for a line of plain text that a subject asked to
// be indented by n spaces.
func (t topicState) indented(n int) int {
	if !t.drawing || t.shift == 0 {
		return n
	}
	return max(n, t.floor) + t.shift
}

// open says whether headings drawn now belong in a topic.
func (t topicState) open() bool { return t.drawing }

// topicTitles and topicSentences name each topic and say what it covers.
var topicTitles = map[subject.Section]string{
	subject.SectionTLS:          "TLS",
	subject.SectionSSH:          "SSH",
	subject.SectionVPN:          "VPN",
	subject.SectionPlatforms:    "PLATFORMS",
	subject.SectionCertificates: "CERTIFICATES AND KEYS",
	subject.SectionDiskBoot:     "DISK AND BOOT",
}

var topicSentences = map[subject.Section]string{
	subject.SectionTLS:          "This section covers everything on this machine that makes or sets up TLS (the encryption behind HTTPS): the software, its settings, and the crypto policy that limits which algorithms that software may use.",
	subject.SectionSSH:          "This section covers everything on this machine that makes or sets up SSH connections: the software, its settings, and the crypto policy that limits which algorithms that software may use.",
	subject.SectionVPN:          "This section covers the VPN software on this machine, and the connections and tunnels it is set up with.",
	subject.SectionPlatforms:    "This section covers what is particular to a runtime or an operating system's cryptography, whatever the programs using it do. Clavesight lists a runtime here only when it has settings or behaviour of its own that change an answer, such as Java's FIPS mode or the .NET Framework's TLS defaults. If a language is not here, its programs follow the system's libraries or have nothing to configure, and they are in the TLS, SSH and VPN tables as usual.",
	subject.SectionCertificates: "This section covers the certificates, keys and signing keys on this machine, and the trust stores that decide which certificates it believes. A key that only one program uses is shown with that program: an SSH server's host keys are under SSH.",
	subject.SectionDiskBoot:     "This section covers how this machine protects its disks and its start-up.",
}

// beginTopic starts drawing a topic. Nothing is written until a sub-section is.
func beginTopic(text *document, section subject.Section) {
	text.topic = topicState{section: section, drawing: true}
}

// endTopic stops drawing the topic.
func endTopic(text *document) {
	text.topic = topicState{}
}

// nestedHeading writes a heading inside the open topic, after the topic's own
// heading and sentence if they are not written yet. The level is 3 for a
// sub-section and 4 for a part of one.
func nestedHeading(text *document, title string, level int) {
	if !text.topic.written {
		text.topic.written = true
		topLevelHeading(text, topicTitles[text.topic.section])
		explain(text, topicSentences[text.topic.section])
		text.topic.shift = 2
	}
	switch {
	case text.html && level == 3: // a section's title, in capitals
		htmlHeading(text, level, sentenceCase(title))
	case text.html:
		htmlHeading(text, level, title)
	case text.markdown && level == 3:
		mdHeading(text, level, sentenceCase(title))
	case text.markdown:
		mdHeading(text, level, title)
	case level == 3: // plain text: a sub-section is in capitals, a part of one is not
		text.topic.floor = 0
		blankLine(text)
		fmt.Fprintf(text, "  %s\n", oneLine(title))
	default:
		text.topic.floor = 4
		blankLine(text)
		fmt.Fprintf(text, "    %s\n", oneLine(title))
	}
}

// blankLine writes an empty line in plain text, unless the last line is
// already empty, as it is after a table.
func blankLine(text *document) {
	if !strings.HasSuffix(text.String(), "\n\n") {
		fmt.Fprintln(text)
	}
}
