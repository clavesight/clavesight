package output

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/estate"
)

// The explanation covers every answer that a report of its kind can give, in
// the colour the answer has in the report, and no answer of another kind. With
// both kinds, each has a table of its own that says whose it is.
func TestGuideCoversEveryAnswer(t *testing.T) {
	server := [][]string{estate.KeyExchangeWords,
		{judgement.ProofPostQuantum, judgement.ProofBoth, judgement.ProofClassical, judgement.ProofNotChecked, judgement.Unknown}}
	machine := [][]string{estate.MachineWords,
		{judgement.ProofPostQuantum, judgement.ProofSome, judgement.ProofClassical, judgement.ProofNoneFound, judgement.Unknown}}
	for name, test := range map[string]struct {
		of   guideFor
		want [][][]string // for each table, the words of key exchange and of certificates
	}{
		"servers":  {guideFor{servers: true}, [][][]string{server}},
		"machines": {guideFor{machines: true}, [][][]string{machine}},
		"both":     {guideFor{servers: true, machines: true}, [][][]string{server, machine}},
	} {
		parts := guide(test.of)
		for i, part := range parts[:2] {
			if len(part.tables) != len(test.want) {
				t.Fatalf("%s, %s: %d tables, want %d", name, part.heading, len(part.tables), len(test.want))
			}
			for j, answers := range part.tables {
				checkGuideTable(t, name+", "+part.heading, answers, test.want[j][i])
				if (answers.whose != "") != (len(part.tables) > 1) {
					t.Errorf("%s, %s: a table is headed %q", name, part.heading, answers.whose)
				}
			}
		}
		checkGuideTable(t, name+", overall", parts[2].tables[0], estate.OverallWords)
	}
}

// checkGuideTable checks that a table explains these answers, each once, in
// any order, and in the colours of the report.
func checkGuideTable(t *testing.T, name string, answers guideTable, want []string) {
	t.Helper()
	got := []string{}
	for _, word := range answers.words {
		got = append(got, word.word)
		level := summaryLevel(word.word)
		if word.level == "" || word.meaning == "" || level != "" && word.level != level {
			t.Errorf("%s: %q has the colour %q and the meaning %q", name, word.word, word.level, word.meaning)
		}
	}
	want = slices.Sorted(slices.Values(want))
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("%s: explains %q, want %q", name, got, want)
	}
}

// A web page has a heading for each part, and a table of the answers; the
// other formats have the same, without the words on the page's toolbar.
func TestHowToReadLayout(t *testing.T) {
	page := drawn(document{html: true}, func(d *document) { writeHowToRead(d, guideFor{servers: true}) })
	wantInOrder(t, page, "<strong>Key exchange</strong>", `<th scope="row"><span class="good">PQ only</span></th><td>nothing but`,
		"</table>", "<strong>Certificate or host key</strong>", `<span class="fair">Classical</span></th>`, "<strong>PQ readiness</strong>", "<strong>Policy</strong>", "<strong>Colours</strong>", "<strong>Search</strong>", "</details>")
	if strings.Contains(page, judgement.PQInSome) {
		t.Error("a server's page explains a machine's answers")
	}
	for name, d := range map[string]document{"text": {}, "Markdown": {markdown: true}} {
		got := drawn(d, func(d *document) { writePlainHowToRead(d, guideFor{servers: true, machines: true}) })
		wantInOrder(t, got, "Key exchange", "A server or client", "PQ only", "A machine or container image", "PQ in some software", "PQ readiness", "Ready", "Policy")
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
