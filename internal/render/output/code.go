package output

import "strings"

// Commands, settings and files named in our own messages are written in
// backticks ("run `update-crypto-policies`") and drawn as code, so they do
// not blur into the words around them: <code> in a web page. Markdown drops
// the backticks (markdownEscape), and plain text and JSON keep them, which
// read well there too.
//
// Scanned text goes through the same cells, so a pair of backticks in it
// also becomes code. That is all it can do: code is shown as text, never
// run or linked.

// codeSpans writes text for a web page, using escape for each piece, with
// each balanced pair of backticks around some text as a <code> element. A
// lone backtick, an empty pair and an unclosed one stay as they are.
func codeSpans(text string, escape func(string) string) string {
	var out strings.Builder
	for {
		open := strings.IndexByte(text, '`')
		if open < 0 {
			break
		}
		close := strings.IndexByte(text[open+1:], '`')
		if close <= 0 {
			break
		}
		inner := text[open+1 : open+1+close]
		if strings.TrimSpace(inner) == "" {
			break
		}
		out.WriteString(escape(text[:open]))
		out.WriteString("<code>")
		out.WriteString(escape(strings.TrimSpace(inner)))
		out.WriteString("</code>")
		text = text[open+close+2:]
	}
	out.WriteString(escape(text))
	return out.String()
}
