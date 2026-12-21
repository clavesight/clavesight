package output

// This file gives a short message in a web page a "?" button that explains
// it. A cell is small, and some messages need a paragraph to explain, so
// the report says it in a few words and the longer account opens when the
// reader clicks the "?" (or reads it as a tooltip, by hovering over it).
//
// The short message is what every format shows, and what is saved: the
// explanation lives here, in helpEntries, and is added by the web page
// alone. An entry names the short message and, so that results saved by
// earlier versions get the same help, the older wordings it replaces.
//
// To explain another message: say it briefly where it is made, then add an
// entry here with the longer text. Write the text for someone who knows
// what the report is about but not the cause of this message.
//
// Like a popup (popup.go) the help is a mark in the cell's text, drawn by
// htmlText and htmlCell, and opens in the same kind of popover.

import (
	"fmt"
	"html"
	"strings"
)

// helpEntry is one explained message.
type helpEntry struct {
	shown string   // what the cell says
	older []string // what earlier versions said, which is shown as shown
	help  string   // the explanation
}

// helpEntries are all the explained messages.
var helpEntries = []helpEntry{
	{
		shown: "FIPS mode: Java loses ML-KEM, ML-DSA, EdDSA and X25519",
		older: []string{"in FIPS mode only what Java can use through the NSS FIPS module (SunPKCS11): no EdDSA, X25519, ML-KEM or ML-DSA"},
		help: "FIPS mode is enabled on this machine, which means Java gets all its cryptography from the system's NSS library, through a link called SunPKCS11. " +
			"In the versions tested (Java 21 and 25 with NSS 3.124) that link could not use EdDSA, X25519, ML-KEM or ML-DSA, and Clavesight assumes the same of other versions. " +
			"Whether NSS itself supports them depends on its version: see the NSS row in the table, if there is one. " +
			"As such, Java programs on this machine are treated as unable to take part in post-quantum key exchange.",
	},
}

// The characters of a help mark: start, between the message and its
// explanation (popupSplit), end.
const (
	helpStart = "\uE009"
	helpEnd   = "\uE00A"
)

// addHelp marks each explained message in value, for a web page.
func addHelp(value string) string {
	for _, entry := range helpEntries {
		for _, phrase := range append([]string{entry.shown}, entry.older...) {
			if strings.Contains(value, phrase) {
				value = strings.ReplaceAll(value, phrase, helpStart+entry.shown+popupSplit+entry.help+helpEnd)
			}
		}
	}
	return value
}

// drawHelp draws the help marks in value (from addHelp) as the message
// followed by a "?" button and its popover, and gives everything else to
// plain.
func drawHelp(value string, plain func(string) string) string {
	var out strings.Builder
	for {
		before, rest, found := strings.Cut(value, helpStart)
		out.WriteString(plain(before))
		if !found {
			return out.String()
		}
		inside, after, closed := strings.Cut(rest, helpEnd)
		if !closed {
			out.WriteString(plain(rest))
			return out.String()
		}
		shown, help, _ := strings.Cut(inside, popupSplit)
		out.WriteString(plain(shown))
		out.WriteString(helpHTML(oneLine(shown), oneLine(help)))
		value = after
	}
}

// helpHTML is the "?" button and the popover. The text is also the button's
// tooltip, so it shows on hover. Its id is numbered with the popups'.
func helpHTML(shown, help string) string {
	text := html.EscapeString(help)
	return fmt.Sprintf(`<button type="button" class="help" popovertarget="list-%[1]s" aria-label="Explain: %[3]s" title="%[2]s">?</button>`+
		`<div popover id="list-%[4]s" class="popup tip"><p>%[2]s</p>`+
		`<button type="button" class="close" popovertarget="list-%[4]s" popovertargetaction="hide">Close</button></div>`,
		popupHere, text, html.EscapeString(shown), popupSame)
}
