package output

import (
	"regexp"
	"testing"
)

// fragment matches a sentence that has no subject of its own, and leans on the
// heading above it: "How the two sides agree the keys", "Everything that follows
// the policy". Such words are for a cell of a table; under a heading a reader
// expects a full sentence.
var fragment = regexp.MustCompile(`^(What|How|Whether|Where|Why|Which|Everything|Every|Other|Items|Optional|Names) `)

// Each sentence under a heading is a full one.
func TestSectionSentencesAreFull(t *testing.T) {
	sentences := map[string]string{}
	for heading, sentence := range sectionSentences {
		sentences[heading] = sentence
	}
	for section, sentence := range topicSentences {
		sentences[topicTitles[section]] = sentence
	}
	for _, of := range []guideFor{{servers: true}, {machines: true}} {
		for _, part := range guide(of) {
			sentences[part.heading] = part.text
		}
	}
	for heading, sentence := range sentences {
		if fragment.MatchString(sentence) || sentence == "" || sentence[len(sentence)-1] != '.' {
			t.Errorf("%s: %q is not a full sentence", heading, sentence)
		}
	}
}
