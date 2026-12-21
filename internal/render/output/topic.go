package output

// The host report is drawn a topic at a time: TLS, SSH, VPN, platforms,
// certificates, disk and boot (subject.Section). Each topic is a section of
// the report, and what the subjects draw for it, each with a heading of its
// own, is its sub-sections. A topic that has nothing in it is not written at
// all, so its heading is written when the first sub-section is.

import (
	"fmt"

	"github.com/clavesight/clavesight/internal/subject"
)

// topicState is the topic being drawn, if any.
type topicState struct {
	section subject.Section
	drawing bool // a topic is being drawn
	written bool // its own heading has been written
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
	subject.SectionTLS:          "Everything on this machine that makes or sets up TLS (the encryption behind HTTPS): the software, its settings, and the crypto policy that limits which algorithms that software may use.",
	subject.SectionSSH:          "Everything on this machine that makes or sets up SSH connections: the software, its settings, and the crypto policy that limits which algorithms that software may use.",
	subject.SectionVPN:          "The VPN software on this machine and the connections and tunnels it is set up with.",
	subject.SectionPlatforms:    "What is particular to a runtime or an operating system's cryptography, whatever the programs using it do. Clavesight lists a runtime here only when it has settings or behaviour of its own that change an answer, such as Java's FIPS mode or the .NET Framework's TLS defaults. If a language is not here, its programs follow the system's libraries or have nothing to configure, and they are in the TLS, SSH and VPN tables as usual.",
	subject.SectionCertificates: "The certificates, keys and signing keys on this machine, and the trust stores that decide which certificates it believes.",
	subject.SectionDiskBoot:     "How this machine protects its disks and its start-up.",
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
	}
	switch {
	case text.html:
		htmlHeading(text, level, title)
	case text.markdown:
		mdHeading(text, level, title)
	case level == 3: // plain text: a sub-section is in capitals, a part of one is not
		fmt.Fprintf(text, "\n  %s\n", title)
	default:
		fmt.Fprintf(text, "  %s\n", title)
	}
}
