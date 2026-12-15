// Package mdtext makes untrusted text safe to put in a Markdown report.
//
// Names, banners and certificate fields come from the machines scanned (in
// listening mode, from anyone who connects). Markdown can carry links,
// images and raw HTML, so none of that text may reach a Markdown file
// unescaped. Every report (package output) uses Escape, so the rules live
// in one place.
package mdtext

import "strings"

// escaper puts a backslash before each character that Markdown could
// otherwise act on: emphasis (* ~; _ is handled by escapeUnderscores), code (`), links and images ([ ] !),
// raw HTML and autolinks (< >), tables (|), headings (#) and entities (&).
// The backslash itself is escaped first. Dots, dashes, colons and
// parentheses that do nothing in the middle of a line are left alone, so
// addresses such as 10.0.0.1:443 stay readable in the raw file.
var escaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "~", `\~`,
	"[", `\[`, "]", `\]`, "!", `\!`, "<", `\<`, ">", `\>`,
	"|", `\|`, "#", `\#`, "&", `\&`,
)

// Escape makes text safe to put on one line of a Markdown file. Control
// characters, including line breaks, become spaces first: the text cannot
// start a line of its own (a heading, say) or pass codes to a terminal.
//
// A few things matter only at the start of a line, and the text may end up
// there (a paragraph, or a table cell's first word): a bullet ("- ", "+ "),
// a rule or heading underline ("---", "==="), a numbered item ("1. ") and
// an indented code block (four spaces). Leading spaces are removed and the
// first character is escaped where it would count.
func Escape(text string) string {
	flat := strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, text)
	flat = escapeUnderscores(escaper.Replace(strings.TrimLeft(flat, " ")))

	if flat != "" && strings.ContainsRune("-+=", rune(flat[0])) {
		return `\` + flat
	}
	digits := 0
	for digits < len(flat) && flat[digits] >= '0' && flat[digits] <= '9' {
		digits++
	}
	if digits > 0 && digits < len(flat) && (flat[digits] == '.' || flat[digits] == ')') &&
		(digits+1 == len(flat) || flat[digits+1] == ' ') {
		return flat[:digits] + `\` + flat[digits:]
	}
	return flat
}

// escapeUnderscores puts a backslash before each _ that Markdown could take
// as emphasis. One between two letters or digits cannot start or end
// emphasis (the CommonMark rule for _ inside a word), so it is left alone:
// names such as TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 stay readable in the
// raw file. Any other _ (at the start or end of a word, or next to another
// _ or a symbol) is escaped.
func escapeUnderscores(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '_' && !(i > 0 && isLetterOrDigit(text[i-1]) && i+1 < len(text) && isLetterOrDigit(text[i+1])) {
			out.WriteByte('\\')
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// isLetterOrDigit is true for an ASCII letter or digit. Other characters
// count as not, which only means more underscores are escaped.
func isLetterOrDigit(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
