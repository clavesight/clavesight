package output

// This file holds the sentence written under each section heading of the
// server and client reports, saying what the section covers, for a reader
// new to the subject (the host report writes its own, with explain). They
// are in one place so they read alike and are easy to change.
//
// A sentence must be true for a server and for a client alike, as both
// reports use the same section names.

import "strings"

// sectionSentences maps a heading (without any explanation in brackets)
// to the sentence written under it.
var sectionSentences = map[string]string{
	// Shared by every report.
	"COMPLIANT FINDINGS":     "Everything the policy classifies as recommended or acceptable, with the reason where the policy gives one.",
	"NON-COMPLIANT FINDINGS": "Everything the policy classifies as non-compliant, with the reason.",
	"NOT COVERED BY POLICY":  "Items the policy has no rule for, so they are neither compliant nor non-compliant.",
	"NOTES":                  "Other things the scan found, which may be worth knowing.",
	"PROBLEMS":               "What the scan could not do, so the report may be incomplete there.",

	// The detail sections, in the order they appear.
	"PROTOCOL VERSIONS":           "The versions of the protocol that can be used. Only TLS 1.3, DTLS 1.3 and IKEv2 can carry a post-quantum key exchange.",
	"KEY EXCHANGE":                "How the two sides agree the keys that encrypt the connection: the part that must be post-quantum to protect traffic recorded today.",
	"CIPHER SUITES":               "The combinations of algorithms a connection can use. In TLS 1.2 and older they include the key exchange; in TLS 1.3 only the encryption.",
	"SIGNATURE SCHEMES":           "The algorithms the server can prove its identity with; it can only use one that matches the key in its certificate.",
	"CERTIFICATES":                "The certificates the server sent, and the certificate authorities above each one.",
	"HOST KEY ALGORITHMS":         "The kinds of host key that can prove the server's identity.",
	"HOST KEYS":                   "The server's own keys, which prove its identity to clients.",
	"PROTOCOL FEATURES SIGNALLED": "Names in the key exchange list that announce extensions rather than algorithms.",
	"ENCRYPTION":                  "The ciphers that can encrypt the messages. They do not need to change for post-quantum readiness, apart from preferring 256-bit keys.",
	"PRF":                         "How the keys are derived from the agreed secret.",
	"INTEGRITY":                   "How each message is checked for tampering, when the cipher does not do it itself.",
	"COMPRESSION":                 "Whether the data is compressed before it is encrypted. Not cryptography, so not rated.",
	"AUTHENTICATION":              "How the two sides prove who they are.",
	"PROPOSALS":                   "The sets of algorithms the client offered; the server picks one.",
	"IKEv1 TRANSFORMS":            "The sets of algorithms the client offered for IKEv1.",
	"SERVER'S CHOICE":             "What the server picked when offered everything: its own preference.",
	"FEATURES ANNOUNCED":          "Optional IKE features announced in the exchange.",
	"VENDOR IDS":                  "The vendor IDs the client sent: they name its software or the features it supports.",
	"SECURITY TYPES":              "The ways the server offers to log in and protect the session.",
	"ORACLE NET LISTENER":         "What the Oracle Net listener on this port said, and what protects connections to it.",
	"PPTP VPN SERVER":             "What the PPTP server said about itself, and what protects connections to it.",
	"OTHER SIGNALS":               "Other things the client's first message shows about it.",
	"EXTENSIONS SENT":             "The TLS extensions in the client's first message, in the order sent.",
	"CONVERSATION BEFORE TLS":     "What the client and clavesight said to each other before TLS started.",
	"HTTPS REQUEST":               "Whether the web server sends visitors to another address, which may need scanning too.",
}

// sectionSentence is the sentence for a heading, or "" if it has none.
func sectionSentence(title string) string {
	name, _, _ := strings.Cut(title, " (")
	return sectionSentences[name]
}

// section starts a section of a server or client report: the heading, and
// the sentence saying what it covers.
func section(text *document, title string) {
	heading(text, title)
	if sentence := sectionSentence(title); sentence != "" {
		explain(text, sentence)
	}
}
