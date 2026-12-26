package output

// This file writes "How to read this report": what the answers at the top of
// a report mean. A web page folds it away under the report's details. The
// readiness report has it as text and Markdown too, as its last section, where it
// does not push the answers off the screen.
//
// It is laid out to be looked things up in, not read through: a heading for
// each answer, a sentence on what the answer is about, and a table of the
// words it can have.

import (
	"fmt"
	"html"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// guidePart is one heading of the explanation, with its sentences and the
// answers it explains.
type guidePart struct {
	heading string
	text    string
	tables  []guideTable
}

// guideTable is the answers that one kind of thing can have. whose says which
// kind, and is "" where there is only one table, which needs no name.
type guideTable struct {
	whose string
	words []guideWord
}

// guideWord is one answer and its meaning. The level is its colour.
type guideWord struct{ level, word, meaning string }

// guideFor says whose answers an explanation is for: a server's or client's, a
// machine's, or both, as in a readiness report.
type guideFor struct{ servers, machines bool }

// tables gives the tables an explanation needs, out of the servers' and the
// machines'. With both, each says whose it is: a machine has many programs, so its
// answers count them, and look out of place among a server's.
func (of guideFor) tables(server []guideWord, machines string, machine []guideWord) []guideTable {
	switch {
	case of.servers && of.machines:
		return []guideTable{{"A server or client", server}, {machines, machine}}
	case of.machines:
		return []guideTable{{"", machine}}
	}
	return []guideTable{{"", server}}
}

// guide is the explanation, in the order of the answers it explains.
func guide(of guideFor) []guidePart {
	unknown := guideAnswer(judgement.Unknown, "the scan could not tell")
	return []guidePart{
		{heading: "Key exchange",
			text: "Key exchange is how two computers agree their encryption keys. PQ means post-quantum: safe from a future quantum computer. " +
				"Traffic protected only by classical key exchange can be recorded today and decrypted later (\"harvest now, decrypt later\").",
			tables: of.tables([]guideWord{
				guideAnswer(judgement.PQOnly, "nothing but post-quantum key exchange is accepted"),
				guideAnswer(judgement.PQWithFallback, "a client that prefers post-quantum gets it. Others get classical encryption"),
				guideAnswer(judgement.ClassicalPreferred, "post-quantum is supported, but classical is chosen first"),
				guideAnswer(judgement.EncryptionOptional, "connections with no encryption are accepted too, which anyone can read today"),
				guideAnswer(judgement.NoPQ, "there is no post-quantum key exchange"),
				unknown,
			}, "A machine or container image, which has many programs", []guideWord{
				guideAnswer(judgement.PQInAll, "all its TLS and SSH software can use post-quantum key exchange, and every VPN connection asks for it first"),
				guideAnswer(judgement.PQInSome, "some of its software can"),
				guideAnswer(judgement.NoPQ, "none of its software can"),
				unknown,
			})},
		{heading: "Certificate or host key",
			text: "A certificate or host key proves who the other end is. A classical one could be forged once there is a quantum computer, " +
				"but does not put traffic recorded today at risk.",
			// The readiness report draws "Not checked" and "None found" in grey.
			tables: of.tables([]guideWord{
				guideAnswer(judgement.ProofPostQuantum, "post-quantum: a quantum computer could not forge it"),
				guideAnswer(judgement.ProofBoth, "both kinds, post-quantum and classical"),
				guideAnswer(judgement.ProofClassical, "RSA or elliptic curve, as nearly all are today. The policy decides whether that is good enough"),
				{levelUnknown, judgement.ProofNotChecked, "the scan cannot see it, as with an IPsec VPN"},
				unknown,
			}, "A machine, which can have many certificates, and SSH servers", []guideWord{
				guideAnswer(judgement.ProofPostQuantum, "all its own certificates are post-quantum. Each SSH server offers a post-quantum host key, and accepts post-quantum keys for logging in"),
				guideAnswer(judgement.ProofSome, "some of that is true"),
				guideAnswer(judgement.ProofClassical, "none of it is. The policy decides whether that is good enough"),
				{levelUnknown, judgement.ProofNoneFound, "it has no certificates of its own, and no SSH server"},
				unknown,
			})},
		{heading: judgement.StatusLabel,
			text: "PQ readiness puts the two together, judged by the policy named at the top of the report.",
			tables: []guideTable{{"", []guideWord{
				guideAnswer(judgement.Ready, "there is nothing to do under that policy"),
				guideAnswer(judgement.CertificateNotReady, "the key exchange is ready, but the policy asks for post-quantum certificates and SSH keys too"),
				// Its colour is that of the key exchange (statusLevel); red is the worst.
				{levelBad, judgement.KeyExchangeNotReady, "the key exchange has to change first"},
				guideAnswer(judgement.Unknown, "one of the two is not known, and the answer depends on it"),
			}}}},
		{heading: "Policy",
			text: "A policy is the set of rules that decides what is good enough. Clavesight's standard policy accepts classical certificates, " +
				"as post-quantum ones are not yet widely available. Its strict policy does not. An organisation can also write its own."},
	}
}

// guideAnswer is an answer in the colour it has everywhere else.
func guideAnswer(word, meaning string) guideWord {
	return guideWord{summaryLevel(word), word, meaning}
}

// writeHowToRead writes the explanation on a web page, folded away under the
// report's details. A report in a card has none: the page has one at its top.
// The last two parts, on colours and the toolbar, are only true of a web page.
func writeHowToRead(text *document, of guideFor) {
	if text.combined {
		return
	}
	closeList(text)
	fmt.Fprintln(text, `<details class="facts guide"><summary>How to read this report</summary>`)
	parts := append(guide(of),
		guidePart{heading: "Colours",
			text: "Colours show how good an answer is. Green means that there is nothing more to do. Amber means that it could be better, though the policy may accept it for now. " +
				"Red means that it needs changing. Grey means that the scan could not tell, or found nothing to judge."},
		guidePart{heading: "Search",
			text: "Search shows only the rows that hold the words you type. The menus beside it choose rows by their answers, " +
				"and the contents list jumps to a section."})
	for _, part := range parts {
		fmt.Fprintf(text, "<p class=\"label\"><strong>%s</strong></p>\n<p>%s</p>\n", html.EscapeString(part.heading), htmlText(part.text))
		for _, answers := range part.tables {
			if answers.whose != "" {
				fmt.Fprintf(text, "<p class=\"whose\">%s</p>\n", html.EscapeString(answers.whose))
			}
			fmt.Fprintln(text, "<table>")
			for _, word := range answers.words {
				fmt.Fprintf(text, "<tr><th scope=\"row\">%s</th><td>%s</td></tr>\n", htmlText(markVerdict(word.level, word.word)), htmlText(word.meaning))
			}
			fmt.Fprintln(text, "</table>")
		}
	}
	fmt.Fprintln(text, "</details>")
}

// writePlainHowToRead writes the explanation in a text or Markdown report.
func writePlainHowToRead(text *document, of guideFor) {
	heading(text, "HOW TO READ THIS REPORT")
	for i, part := range guide(of) {
		if text.markdown {
			fmt.Fprintf(text, "\n**%s**\n", part.heading)
		} else {
			if i > 0 {
				fmt.Fprintln(text)
			}
			fmt.Fprintf(text, "  %s\n", part.heading)
		}
		noteAt(text, 4, part.text)
		for _, answers := range part.tables {
			fmt.Fprintln(text)
			if answers.whose != "" {
				noteAt(text, 4, answers.whose+":")
			}
			rows := make([][]string, len(answers.words))
			for i, word := range answers.words {
				rows[i] = []string{word.word + ":", word.meaning}
			}
			table(text, 6, rows)
		}
	}
}
