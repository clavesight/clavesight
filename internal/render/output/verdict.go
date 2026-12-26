package output

// This file decides how a verdict reads: the policy's classification of
// something (compliant, non-compliant, not covered) and the
// first words of the summary lines (PQ only, Classical, Ready, ...).
//
// A verdict is written into the report's text with an invisible mark
// around it (markVerdict). Each format then draws the marked word its own
// way, so the verdict step works like the other layout helpers (heading,
// table, note):
//
//   - plain text: the word alone;
//   - Markdown: a symbol before the word, and the word in bold where it
//     needs attention ("❌ **non-compliant**");
//   - a web page: the word in colour (green, amber or red).
//
// Only the words clavesight writes as verdicts are marked, so the same
// words in a sentence or in a scanned name are never coloured.
//
// The mark is made of characters from Unicode's "private use" area, which
// mean nothing in normal text. A scanned name that held them on purpose
// could at most colour some of its own text; printable removes any that
// are left over, so they never reach the finished report.

import (
	"fmt"
	"html"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/mdtext"
	"github.com/clavesight/clavesight/internal/subject"
)

// The characters that make up a mark: start, level, split, word, end.
const (
	verdictStart = ""
	verdictSplit = ""
	verdictEnd   = ""
)

// The four levels a verdict can have. Each format draws a level, not a
// word, so "non-compliant" and "No PQ" look the same.
const (
	levelGood    = "good"    // compliant, PQ only, Ready
	levelFair    = "fair"    // compliant but not preferred, Classical preferred
	levelBad     = "bad"     // non-compliant, No PQ
	levelUnknown = "unknown" // not covered, Unknown
)

// markVerdict puts the mark around a verdict word.
func markVerdict(level, word string) string {
	return verdictStart + level + verdictSplit + word + verdictEnd
}

// classLevel is the level of a policy classification, or "" if it is not
// one (such as "not assessed", which is shown without a mark).
func classLevel(classification string) string {
	switch classification {
	case policy.Compliant:
		return levelGood
	case policy.NotPreferred:
		return levelFair
	case policy.NonCompliant:
		return levelBad
	case policy.NotCovered, policy.NotJudged:
		return levelUnknown
	}
	return ""
}

// notPreferredReason is the reason shown for something that is compliant but
// not preferred when the policy gives none: without it, plain text would not
// tell the two kinds of compliant apart. Every such rule of the built-in
// policy has a reason; one in a user's own file may not.
const notPreferredReason = "not preferred"

// readableClass is a classification as the readable reports write it. Both
// kinds of compliant are "compliant": the policy is followed either way, and
// the colour and the reason say that one of them could be better.
func readableClass(classification string) string {
	switch classification {
	case policy.NotPreferred:
		return "compliant"
	case policy.NotCovered:
		return "not covered"
	case policy.NotJudged:
		return "not judged"
	}
	return classification
}

// classWord is a classification, marked as a verdict.
func classWord(classification string) string {
	level := classLevel(classification)
	if level == "" {
		return classification
	}
	return markVerdict(level, readableClass(classification))
}

// classText shows a classification with its reason, for example
// "non-compliant (SHA-1: SHA-1 is deprecated)", for a table column. Blank
// if not classified.
func classText(classification string, reason string) string {
	switch {
	case classification == policy.NotPreferred && reason == "":
		reason = notPreferredReason
	case classification == policy.NotCovered:
		// "not covered (not covered by the policy: X)" would say it twice.
		reason = strings.TrimPrefix(strings.TrimPrefix(reason, policy.NotCoveredReason), ": ")
	}
	if reason == "" {
		return classWord(classification)
	}
	return classWord(classification) + " (" + reason + ")"
}

// withClass is classText for adding to the end of a value, for example
// "RSA 2048 bits [compliant]". Blank if not classified.
func withClass(classification string, reason string) string {
	if classification == "" {
		return ""
	}
	return " [" + classText(classification, reason) + "]"
}

// verdictText is classText for a verdict from the policy's judgement.
func verdictText(verdict judgement.Verdict) string {
	return classText(verdict.Classification, verdict.Reason())
}

// withVerdict is withClass for a verdict from the policy's judgement.
func withVerdict(verdict judgement.Verdict) string {
	return withClass(verdict.Classification, verdict.Reason())
}

// orNotJudged gives a judgement to read even for a report the policy did
// not judge: an empty one, which judges nothing.
func orNotJudged(v *judgement.Report) *judgement.Report {
	if v == nil {
		return &judgement.Report{}
	}
	return v
}

// serverVerdicts gives a server report's verdicts, or none if it was not
// judged, so each protocol's judgement can be read without checking.
func serverVerdicts(report *netreport.Server) *judgement.Verdicts {
	if report.Verdicts == nil {
		return &judgement.Verdicts{}
	}
	return report.Verdicts
}

// clientVerdicts is serverVerdicts for a client report.
func clientVerdicts(report *netreport.Client) *judgement.Verdicts {
	if report.Verdicts == nil {
		return &judgement.Verdicts{}
	}
	return report.Verdicts
}

// writeVerdictFindings writes the findings of a judgement (writeFindings),
// with the report's problems.
func writeVerdictFindings(text *document, v *judgement.Report, problems []string) {
	v = orNotJudged(v)
	writeFindings(text, v, problems)
}

// notesWith gives a report's notes: the scanner's, then the policy's own.
func notesWith(notes []string, v *judgement.Report) []string {
	if v == nil || len(v.Notes) == 0 {
		return notes
	}
	return append(append([]string{}, notes...), v.Notes...)
}

// notAssessed is shown where a classification would be, for something the
// policy did not judge: "not assessed", with the reason in brackets if
// there is one, in the same form as classText. It has no mark: there is
// nothing to draw attention to.
func notAssessed(reason string) string {
	return classText("not assessed", reason)
}

// rootVerdict is a root key's classification, with the reason only when it
// needs attention: every sound root key has the same long reason (no
// post-quantum roots exist yet), which would only repeat.
func rootVerdict(v judgement.Verdict) string {
	classification := v.Classification
	if classification == policy.Compliant || classification == policy.NotPreferred {
		return classText(classification, "") // "compliant", or "compliant (not preferred)"
	}
	return classText(classification, extraReasons(v))
}

// policyColumn is a row's COMPLIANCE column in the host report: the
// classification, the policy's reason where it says more than the REASON
// column (which already says why there is no post-quantum key exchange),
// and what else the program allows that the policy does not. For example
// "non-compliant (end of life upstream since September 2023); also
// allows: SHA-1 handshake signatures, RSA keys under 2048 bits". Empty if
// not classified.
func policyColumn(v judgement.Verdict, also []string) string {
	if v.Classification == "" {
		return ""
	}
	text := classText(v.Classification, extraReasons(v))
	if len(also) > 0 {
		text += "; also allows: " + strings.Join(also, ", ")
	}
	return text
}

// extraReasons is a verdict's reason without the names of the policy's
// rules ("OpenSSL-1.1: ") and without "no post-quantum key exchange", which
// the REASON column already explains.
func extraReasons(v judgement.Verdict) string {
	kept := []string{}
	for _, reason := range v.Reasons {
		if reason.Text != policy.NoPostQuantumReason {
			kept = append(kept, reason.Text)
		}
	}
	return strings.Join(kept, "; ")
}

// answerText is a post-quantum readiness answer (hostreport.ReadyYes and so
// on) in the words of every readable report ("ready", "not ready", ...),
// marked as a verdict: ready is good, partly fair, not ready bad.
func answerText(answer string) string {
	word := hostreport.AnswerWord(answer)
	switch answer {
	case hostreport.ReadyYes:
		return markVerdict(levelGood, word)
	case hostreport.ReadyPartly:
		return markVerdict(levelFair, word)
	case hostreport.ReadyNo:
		return markVerdict(levelBad, word)
	case hostreport.ReadyUnknown:
		return markVerdict(levelUnknown, word)
	}
	return word
}

// ---------------------------------------------------------------------------
// The summary lines
// ---------------------------------------------------------------------------

// summaryLevel is the level of a summary line's first words. "Not checked" and
// "None found" have none: there is nothing to draw attention to. PQ with
// fallback is as good as PQ only: the server has done its part, and whether
// the fallback is used is up to its clients.
func summaryLevel(word string) string {
	switch word {
	case judgement.PQOnly, judgement.PQWithFallback, judgement.PQInAll, judgement.ProofPostQuantum, judgement.Ready:
		// PQWithFallback is ProofBoth too: the words are the same.
		return levelGood
	case judgement.ClassicalPreferred, judgement.PQInSome, judgement.ProofClassical, judgement.ProofSome, judgement.CertificateNotReady:
		return levelFair
	case judgement.NoPQ, judgement.EncryptionOptional:
		return levelBad
	case judgement.Unknown:
		return levelUnknown
	}
	return ""
}

// marked marks the first words of a summary line (everything before the
// reason in brackets) as a verdict of a level.
func marked(level, value string) string {
	word, _, _ := strings.Cut(value, " (")
	if level == "" {
		return value
	}
	return markVerdict(level, word) + strings.TrimPrefix(value, word)
}

// summaryValue marks a summary line with the level of its state.
func summaryValue(line judgement.Line) string {
	return marked(summaryLevel(line.State), line.String())
}

// statusLevel is summaryLevel for the overall line. "Key exchange not ready" is
// as bad as the key exchange is: red without post-quantum, and amber where it
// is there but not always used.
func statusLevel(sum subject.Summary) string {
	if sum.Status.State == judgement.KeyExchangeNotReady {
		return summaryLevel(sum.KeyExchange.State)
	}
	return summaryLevel(sum.Status.State)
}

// statusValue is summaryValue for the overall line.
func statusValue(sum subject.Summary) string {
	return marked(statusLevel(sum), sum.Status.String())
}

// summaryLines writes the summary lines at the top of a report, as a table
// with no heading.
func summaryLines(text *document, sum subject.Summary) {
	fmt.Fprintln(text)
	rows := [][]string{{"Key exchange:", summaryValue(sum.KeyExchange)}}
	if sum.Certificate.State != "" {
		rows = append(rows, []string{sum.CertificateLabel + ":", summaryValue(sum.Certificate)})
	}
	rows = append(rows, []string{judgement.StatusLabel + ":", statusValue(sum)})
	if text.http3 != nil {
		other := serverSummary(text.subjects, text.http3)
		rows = append(rows, []string{"HTTP/3:", marked(statusLevel(other), other.Status.State) + " (a service of its own: see the QUIC report below)"})
	}
	if text.html {
		summaryBoxes(text, rows)
		return
	}
	table(text, 0, rows)
}

// summaryBoxes draws the summary lines on a web page as boxes side by side,
// like the totals at the top of the readiness report: what each answer is
// of, then the answer.
func summaryBoxes(text *document, rows [][]string) {
	closeFacts(text)
	writeHowToRead(text, guideFor{servers: !text.machine, machines: text.machine})
	closeList(text)
	fmt.Fprintln(text, `<div class="boxes">`)
	for _, row := range rows {
		fmt.Fprintf(text, "<div class=\"box\"><div class=\"what\">%s</div><div class=\"says\">%s</div></div>\n",
			html.EscapeString(oneLine(strings.TrimSuffix(row[0], ":"))), htmlText(row[1]))
	}
	fmt.Fprintln(text, "</div>")
}

// ---------------------------------------------------------------------------
// Drawing a marked verdict in each format
// ---------------------------------------------------------------------------

// drawVerdicts draws a value that may hold marked verdicts: the text
// between them goes through plain (for escaping), each verdict through
// verdict. A mark with an unknown level is drawn as plain text.
func drawVerdicts(value string, plain func(text string, first bool) string, verdict func(level, word string) string) string {
	var out strings.Builder
	first := true
	for {
		before, rest, found := strings.Cut(value, verdictStart)
		if before != "" || !found {
			out.WriteString(plain(before, first))
		}
		if !found {
			return out.String()
		}
		first = false
		inside, after, closed := strings.Cut(rest, verdictEnd)
		level, word, split := strings.Cut(inside, verdictSplit)
		switch {
		case closed && split && (level == levelGood || level == levelFair || level == levelBad || level == levelUnknown):
			out.WriteString(verdict(level, word))
		case closed && split:
			out.WriteString(plain(word, false))
		default: // a start with no end: drop the mark, keep the text
			after = inside
		}
		value = after
	}
}

// plainVerdicts is a value with its marks removed, the words kept: how
// verdicts look in plain text.
func plainVerdicts(value string) string {
	return drawVerdicts(value,
		func(text string, _ bool) string { return text },
		func(_, word string) string { return word })
}

// markdownSymbols are the symbols Markdown puts before a verdict.
var markdownSymbols = map[string]string{
	levelGood:    "✅",
	levelFair:    "⚠️",
	levelBad:     "❌",
	levelUnknown: "❓",
}

// markdownEscape is mdtext.Escape for text that has backticks round the
// commands, settings and files it names (code.go): a pair round tame text is a
// code span, and the rest is escaped, so scanned words still reach the file
// escaped.
func markdownEscape(text string) string {
	return mdtext.EscapeWithCode(text)
}

// markdownVerdicts escapes a value for Markdown and draws its verdicts
// with a symbol, in bold where they need attention. Only the very start
// of a value can start a Markdown line, so only there are leading spaces
// dropped (which mdtext.Escape does); later pieces keep theirs, as in
// "non-compliant (reason)".
func markdownVerdicts(value string) string {
	return drawVerdicts(value,
		func(text string, first bool) string {
			if first {
				return markdownEscape(text)
			}
			trimmed := strings.TrimLeft(text, " ")
			return text[:len(text)-len(trimmed)] + markdownEscape(trimmed)
		},
		func(level, word string) string {
			word = mdtext.Escape(word)
			if level == levelBad || level == levelUnknown {
				word = "**" + word + "**"
			}
			return markdownSymbols[level] + " " + word
		})
}

// htmlClasses are the classes (colours) of the web page for each level;
// the colours are in the page's styles (html.go).
var htmlClasses = map[string]string{
	levelGood:    "good",
	levelFair:    "fair",
	levelBad:     "bad",
	levelUnknown: "unknown",
}
