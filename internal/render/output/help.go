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
	"slices"
	"strings"
)

// helpEntry is one explained message.
type helpEntry struct {
	shown string   // what the cell says
	older []string // what earlier versions said, which is shown as shown
	help  string   // the explanation
	// atEnd says the entry explains a whole cell, not the phrase: shown and
	// older are phrases that tell the entry applies, the cell is left as it
	// is, and the "?" goes at its end. Only the first such entry that
	// applies to a cell is used, so list the more particular ones first.
	atEnd bool
}

var helpEntries = []helpEntry{
	{
		shown: "FIPS mode: Java loses ML-KEM, ML-DSA, EdDSA and X25519",
		older: []string{"in FIPS mode only what Java can use through the NSS FIPS module (SunPKCS11): no EdDSA, X25519, ML-KEM or ML-DSA"},
		help: "FIPS mode is enabled on this machine, which means Java gets all its cryptography from the system's NSS library, through a link called `SunPKCS11`. " +
			"In the versions tested (Java 21 and 25 with NSS 3.124) that link could not use EdDSA, X25519, ML-KEM or ML-DSA, and Clavesight assumes the same of other versions. " +
			"Whether NSS itself supports them depends on its version: see the NSS row in the table, if there is one. " +
			"As such, Java programs on this machine are treated as unable to take part in post-quantum key exchange.",
	},
	{
		shown: ", but installed software links to it",
		atEnd: true,
		help: "No running program had loaded this library when the scan ran, but programs installed on this machine are built to load it (they \u201clink\u201d to it) and will do so whenever they start. " +
			"A library like that still counts towards the PQ readiness answer at the top of the report, because those programs can start at any time. " +
			"The cell names them, behind a button when the list is long.",
	},
	{
		// The same after a scan that could not see every running program: first,
		// as its words include the next entry's.
		shown: "seen using it, and no installed software was found that links to it",
		atEnd: true,
		help: "No running program was seen to have loaded this library, and the scan found no installed program built to load it at runtime. " +
			"Clavesight was not run as root or administrator, however, so a program it could not look into may be using the library. " +
			"To be safe, the library counts towards the PQ readiness answer at the top of the report.",
	},
	{
		shown: ", and no installed software was found that links to it",
		atEnd: true,
		help: "No running program had loaded this library, and the scan found no installed program built to load it at runtime. " +
			"This report assumes that the library is unused, and does not count it towards the PQ readiness answer at the top of the report. " +
			"The exception is a machine where no such software is in use at all: everything found there counts.",
	},
	{
		shown: ", and the disk was not fully searched, so installed software may link to it",
		atEnd: true,
		help: "Only some of the disk was searched (a folder was left out with `--skip-path` or the search was limited with `--search-path`), so the scan cannot say whether installed software is built to load this library. " +
			"Search the whole disk to find out.",
	},
	{
		shown: "seen using it",
		older: []string{"not seen running"},
		atEnd: true,
		help: "Clavesight was not run as root or administrator, so it could look into only some of the running programs. " +
			"A program it could not look into may be using this, so \u201cnot seen\u201d does not mean \u201cnot used\u201d. " +
			"To be safe, everything listed then counts towards the PQ readiness answer at the top of the report. Scan as root or administrator to see every process.",
	},
	{
		shown: notFromPackageMark,
		help: "The package manager (`rpm`, `dpkg` and so on) did not install this file, so system updates will not replace it. " +
			"It may have come with another program, been put there by another installer such as `pip` or a vendor's setup program, or been installed by hand. " +
			"Whoever installed it has to update it.",
	},
	{
		shown: "FIPS mode: its FIPS provider",
		atEnd: true,
		help: "In FIPS mode OpenSSL does its cryptography in a separate FIPS provider module, and can use only the algorithms that module has. " +
			"The module has a version of its own, which can be older than OpenSSL: RHEL 9's FIPS provider is 3.0.7, which has no ML-KEM (it came with 3.5), whatever the version of the OpenSSL beside it. " +
			"For that reason the answer here is the provider's, not OpenSSL's. " +
			"Outside FIPS mode OpenSSL uses its default provider, so its own version decides and this message does not appear.",
	},
	{
		shown: ", and the crypto policy allows it",
		atEnd: true,
		help: cryptoPolicyHelp + "Here the policy in force lists at least one ML-KEM group, so nothing in the policy stops this library from offering ML-KEM. " +
			"Supports means the code can do it, and the policy is one of the settings that decide whether it is offered.",
	},
	{
		shown: ", and it does not follow the crypto policy",
		atEnd: true,
		help: cryptoPolicyHelp + "This copy does not follow it: OpenSSL follows the policy only when its `openssl.cnf` brings the policy in, and a copy that came with another program or was built by hand reads its own configuration. " +
			"The policy therefore neither allows nor blocks ML-KEM for this copy, and Clavesight judges it by what the library supports. " +
			"Check the settings of the program that uses it if that matters.",
	},
	{
		shown: "supports ML-KEM",
		atEnd: true,
		help:  supportsHelp,
	},
	{
		shown: "offers X25519MLKEM768",
		atEnd: true,
		help: "A program that carries its own TLS (a Go program, a Java installation) is judged on what its connections do. " +
			"\u201cOffers X25519MLKEM768\u201d means that in an ordinary connection, with no special settings, the program includes the hybrid key exchange X25519MLKEM768 (X25519 combined with ML-KEM-768) among the choices it gives the server, so a server that supports it can agree to it. " +
			"A library, by contrast, is judged on what its code supports, because what it offers depends on the program using it.",
	},
	{
		// The sentence at the top of the TLS part of the CRYPTO POLICY
		// section (subject/cryptopolicy).
		shown: "the system's own libraries",
		help: "Red Hat's family of Linux systems (RHEL, AlmaLinux, Rocky Linux, Fedora) keeps one list of allowed algorithms. " +
			"OpenSSL, GnuTLS, NSS, libssh, OpenSSH and Java follow it when they come from the distribution's packages, and so do programs that use those libraries. " +
			"It does not cover a program that carries its own TLS (a Go or Rust program, or Node.js with its built-in OpenSSL), a library installed by hand or bundled with a program or container image, or a Java installed by hand. " +
			"Clavesight judges those on their own, in the software tables. " +
			"A program's own settings, such as nginx's `ssl_protocols`, are separate again: they are in the service settings.",
	},
}

// The explanations of the Reason column's library messages (the phrases are
// made in subject/libraries/readiness.go). They are written for someone who
// knows what a TLS library is, but not what a crypto policy or a FIPS
// provider does to one.
const (
	cryptoPolicyHelp = "A crypto policy is a system-wide list, set with `update-crypto-policies` on the Red Hat family (RHEL, AlmaLinux, Rocky Linux, Fedora), of the key exchanges and algorithms that the system's TLS and SSH libraries may use. " +
		"It is separate from FIPS mode, although FIPS mode normally selects a stricter policy. " +
		"OpenSSL, GnuTLS, NSS and libssh installed from the distribution's packages follow it, and a library that supports ML-KEM still cannot use it if the policy leaves ML-KEM out (RHEL 9's DEFAULT policy does). "

	supportsHelp = "\u201cSupports ML-KEM\u201d says that the library's code can do the post-quantum key exchange ML-KEM. " +
		"It does not say that every connection uses it: whether a handshake offers ML-KEM also depends on the library's default settings, the crypto policy, and the program using the library. " +
		"Where a library supports ML-KEM but would not offer it unless asked (GnuTLS without a policy or settings file that lists it, Botan before 3.7, wolfSSL), the Reason says so. " +
		"A program that carries its own TLS is judged differently, on what its connections do: see \u201coffers X25519MLKEM768\u201d."
)

// helpEntries are all the explained messages.: start, between the message and its
// explanation (popupSplit), end.
const (
	helpStart = "\uE009"
	helpEnd   = "\uE00A"
)

// addHelp marks each explained message in value, for a web page.
func addHelp(value string) string {
	explainedAtEnd := false
	for _, entry := range helpEntries {
		if entry.atEnd {
			if explainedAtEnd {
				continue
			}
			for _, phrase := range phrases(entry) {
				if strings.Contains(value, phrase) {
					value += helpStart + popupSplit + entry.help + helpEnd // no message of its own: the cell is it
					explainedAtEnd = true
					break
				}
			}
			continue
		}
		for _, phrase := range phrases(entry) {
			if strings.Contains(value, phrase) {
				value = strings.ReplaceAll(value, phrase, helpStart+entry.shown+popupSplit+entry.help+helpEnd)
			}
		}
	}
	return value
}

// phrases are the wordings of an entry to look for: each also with a capital
// first letter, as a message that starts a cell is written that way (see
// capitalReason).
func phrases(entry helpEntry) []string {
	found := []string{}
	for _, phrase := range append([]string{entry.shown}, entry.older...) {
		for _, wording := range []string{phrase, capitalise(phrase)} {
			// Once each: a phrase replaced twice would be marked inside its own mark.
			if !slices.Contains(found, wording) {
				found = append(found, wording)
			}
		}
	}
	return found
}

// drawHelp draws the help marks in value (from addHelp) as the message
// followed by a "?" button and its popover, and gives everything else to
// plain.
func drawHelp(value string, plain func(string) string) string {
	return drawHelpIn(value, plain, false)
}

// drawHelpIn is drawHelp that can put the message in a span of class
// "prose", which a column of paths (monospace) draws in the ordinary font:
// the message is Clavesight's own words, not a path.
func drawHelpIn(value string, plain func(string) string, prose bool) string {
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
		if prose && shown != "" {
			out.WriteString(`<span class="prose">` + plain(shown) + `</span>`)
		} else {
			out.WriteString(plain(shown))
		}
		out.WriteString(helpHTML(oneLine(shown), oneLine(help)))
		value = after
	}
}

// helpHTML is the "?" button and the popover. The text is also the button's
// tooltip, so it shows on hover. Its id is numbered with the popups'.
func helpHTML(shown, help string) string {
	// The tooltip is plain text, so it has no code marks; the popover shows
	// them as code.
	text := html.EscapeString(strings.ReplaceAll(help, "`", ""))
	body := codeSpans(help, func(piece string) string { return markPaths(piece, html.EscapeString) })
	if shown == "" {
		shown = "this message"
	}
	return fmt.Sprintf(`<button type="button" class="help" popovertarget="list-%[1]s" aria-label="Explain: %[3]s" title="%[2]s">?</button>`+
		`<div popover id="list-%[4]s" class="popup tip"><p>%[5]s</p>`+
		`<button type="button" class="close" popovertarget="list-%[4]s" popovertargetaction="hide">Close</button></div>`,
		popupHere, text, html.EscapeString(shown), popupSame, body)
}
