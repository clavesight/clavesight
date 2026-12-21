package mdtext

import (
	"strconv"
	"strings"
	"unicode"
)

// EscapeWithCode is Escape for text that may name a command, a setting or a
// file in backticks ("run `update-crypto-policies`"), which Markdown shows as
// code.
//
// The text may also hold scanned words, and a backtick in one could pair with
// a backtick in another, with whatever lies between. So a pair of backticks
// is a code span only if what is inside is tame: letters, digits, spaces and
// the punctuation of a setting or command (see tame), nothing Markdown could
// act on. Anything else, and any lone backtick, is escaped as Escape does, so
// the rule that scanned text reaches the file escaped holds: whatever a span
// leaves bare is what Escape would have left bare.
func EscapeWithCode(text string) string {
	// Our placeholder characters must not come from the scan.
	text = strings.Map(func(r rune) rune {
		if r == spanStart || r == spanEnd {
			return -1
		}
		return r
	}, text)

	var spans []string
	var rest strings.Builder
	for {
		open := strings.IndexByte(text, '`')
		if open < 0 {
			break
		}
		close := strings.IndexByte(text[open+1:], '`')
		if close < 0 {
			break
		}
		inner := strings.TrimSpace(text[open+1 : open+1+close])
		if inner == "" || !tame(inner) {
			// Not a span: this backtick is an ordinary character (it is
			// escaped below), and the next one may open a span.
			rest.WriteString(text[:open+1])
			text = text[open+1:]
			continue
		}
		rest.WriteString(text[:open])
		rest.WriteRune(spanStart)
		rest.WriteString(strconv.Itoa(len(spans)))
		rest.WriteRune(spanEnd)
		spans = append(spans, "`"+inner+"`")
		text = text[open+close+2:]
	}
	rest.WriteString(text)

	out := Escape(rest.String())
	for i, span := range spans {
		out = strings.Replace(out, string(spanStart)+strconv.Itoa(i)+string(spanEnd), span, 1)
	}
	return out
}

// tame says that text holds nothing Markdown acts on, inside a span or out of
// one: letters, digits, spaces, and . , : ; = + / ' " ( ) - @ % $ ? { } ^ _.
// An underscore is fine because Markdown ignores it inside a word (see
// escapeUnderscores), and a name that starts or ends with one is not tame.
func tame(text string) bool {
	for i, r := range text {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ':
		case strings.ContainsRune(".,:;=+/'\"()-@%$?{}^", r):
		case r == '_':
			if i == 0 || i == len(text)-1 || text[i-1] == '_' || text[i+1] == '_' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// The characters that stand for a code span while the rest is escaped: from
// the Unicode private use area, which Escape leaves alone.
const (
	spanStart = '\uE0F0'
	spanEnd   = '\uE0F1'
)
