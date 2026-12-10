// Package mdtext makes untrusted text safe to put in a Markdown report.
//
// Names, banners and certificate fields come from the machines scanned (in
// listening mode, from anyone who connects). Markdown can carry links,
// images and raw HTML, so none of that text may reach a Markdown file
// unescaped. Both the readiness report (package estate) and the scan
// reports (package output) use Escape, so the rules live in one place.
package mdtext

import "strings"

// escaper puts a backslash before each character that Markdown could
// otherwise act on: emphasis (* _ ~), code (`), links and images ([ ] !),
// raw HTML and autolinks (< >), tables (|), headings (#) and entities (&).
// The backslash itself is escaped first. Dots, dashes, colons and
// parentheses that do nothing in the middle of a line are left alone, so
// addresses such as 10.0.0.1:443 stay readable in the raw file.
var escaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "~", `\~`,
	"[", `\[`, "]", `\]`, "!", `\!`, "<", `\<`, ">", `\>`,
	"|", `\|`, "#", `\#`, "&", `\&`,
)

// Escape makes text safe to put on one line of a Markdown file. Control
// characters, including line breaks, become spaces first: the text cannot
// start a line of its own (a heading, say) or pass codes to a terminal.
func Escape(text string) string {
	flat := strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, text)
	return escaper.Replace(flat)
}
