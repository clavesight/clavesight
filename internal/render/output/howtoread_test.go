package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/estate"
)

// The explanation covers every answer that a report of its kind can give, in
// the colour the answer has in the report, and no answer of another kind.
func TestGuideCoversEveryAnswer(t *testing.T) {
	for name, test := range map[string]struct {
		of   guideFor
		want []string
	}{
		"servers":  {guideFor{servers: true}, estate.KeyExchangeWords},
		"machines": {guideFor{machines: true}, estate.MachineWords},
		"both":     {guideFor{servers: true, machines: true}, estate.AllKeyExchangeWords},
	} {
		parts := guide(test.of)
		got := map[string]bool{}
		for _, word := range parts[0].words {
			got[word.word] = true
			if word.level != summaryLevel(word.word) || word.level == "" {
				t.Errorf("%s: %q has the colour %q", name, word.word, word.level)
			}
		}
		if len(got) != len(test.want) {
			t.Errorf("%s: explains %d answers, want %d: %v", name, len(got), len(test.want), got)
		}
		for _, word := range test.want {
			if !got[word] {
				t.Errorf("%s: %q is not explained", name, word)
			}
		}
	}
	// "Unknown" is explained under key exchange, and means the same here.
	overall := map[string]bool{judgement.Unknown: true}
	for _, word := range guide(guideFor{})[2].words {
		overall[word.word] = true
	}
	for _, word := range estate.OverallWords {
		if !overall[word] {
			t.Errorf("the overall answer %q is not explained", word)
		}
	}
}

// A web page has a heading for each part, and a table of the answers; the
// other formats have the same, without the words on the page's toolbar.
func TestHowToReadLayout(t *testing.T) {
	page := drawn(document{html: true}, func(d *document) { writeHowToRead(d, guideFor{servers: true}) })
	wantInOrder(t, page, "<strong>Key exchange</strong>", `<th scope="row"><span class="good">PQ only</span></th><td>nothing but`,
		"</table>", "<strong>Certificate or host key</strong>", "<strong>Overall</strong>", "<strong>Policy</strong>", "<strong>Colours</strong>", "<strong>Finding things</strong>", "</details>")
	if strings.Contains(page, judgement.PQInSome) {
		t.Error("a server's page explains a machine's answers")
	}
	for name, d := range map[string]document{"text": {}, "Markdown": {markdown: true}} {
		got := drawn(d, func(d *document) { writePlainHowToRead(d, guideFor{servers: true, machines: true}) })
		wantInOrder(t, got, "Key exchange", "PQ only", "PQ in some software", "Overall", "Ready", "Policy")
		if strings.Contains(got, "search box") {
			t.Errorf("%s speaks of a search box", name)
		}
	}
}

// The policy has a line of its own on a page, so that it is not missed, and
// stays in the one line of a card.
func TestPolicyLine(t *testing.T) {
	rows := [][]string{{"Made:", "today"}, {policyLabel, "Strict <1>"}}
	write := func(d *document) { writeHeader(d, rows, []headline{{"Made:", "made "}}, "Details") }
	wantInOrder(t, drawn(document{html: true}, write), `<p class="meta">made today</p>`, `<p class="policy"><strong>Policy:</strong> Strict &lt;1&gt;</p>`)
	card := drawn(document{html: true, combined: true}, write)
	wantInOrder(t, card, `<p class="meta">made today · policy: Strict &lt;1&gt;</p>`)
	if strings.Contains(card, `class="policy"`) {
		t.Error("a card repeats the policy on a line of its own")
	}
}
