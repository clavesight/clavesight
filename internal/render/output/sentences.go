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
	"COMPLIANT FINDINGS":     "This section lists everything that follows the policy. Where something else would be better, the reason says why.",
	"NON-COMPLIANT FINDINGS": "This section lists everything that does not follow the policy, with the reason.",
	"NOT COVERED BY POLICY":  "This section lists the items that the policy has no rule for, so they are neither compliant nor non-compliant.",
	"NOTES":                  "This section lists other things the scan found, which may be worth knowing.",
	"PROBLEMS":               "This section lists what the scan could not do. The report may be incomplete there.",

	// The detail sections, in the order they appear.
	"PROTOCOL VERSIONS":           "This section lists the versions of the protocol that can be used. Only TLS 1.3, DTLS 1.3 and IKEv2 can carry a post-quantum key exchange.",
	"KEY EXCHANGE":                "Key exchange is how the two sides agree the keys that encrypt the connection. It must be post-quantum to protect traffic recorded today.",
	"CIPHER SUITES":               "A cipher suite is a combination of algorithms that a connection can use. In TLS 1.2 and older it includes the key exchange; in TLS 1.3 only the encryption.",
	"SIGNATURE SCHEMES":           "Signature schemes are the algorithms that prove a server's identity. A server can only use one that matches the key in its certificate.",
	"CERTIFICATES":                "This section lists the certificates the server sent, and the certificate authorities above each one.",
	"HOST KEY ALGORITHMS":         "This section lists the kinds of host key that can prove the server's identity.",
	"HOST KEYS":                   "Host keys are the server's own keys, which prove its identity to clients.",
	"PROTOCOL FEATURES SIGNALLED": "This section lists names in the key exchange list that announce extensions rather than algorithms.",
	"ENCRYPTION":                  "This section lists the ciphers that can encrypt the messages. They do not need to change for post-quantum readiness, apart from preferring 256-bit keys.",
	"PRF":                         "A PRF (pseudorandom function) derives the keys from the agreed secret.",
	"INTEGRITY":                   "This section lists the algorithms that check each message for tampering, when the cipher does not do it itself.",
	"COMPRESSION":                 "Data can be compressed before it is encrypted. Compression is not cryptography, so it is not rated.",
	"AUTHENTICATION":              "Authentication is how the two sides prove who they are.",
	"PROPOSALS":                   "A proposal is a set of algorithms that the client offered. The server picks one.",
	"IKEv1 TRANSFORMS":            "A transform is a set of algorithms that the client offered for IKEv1.",
	"SERVER'S CHOICE":             "The server picked these when offered everything, so they are its own preference.",
	"FEATURES ANNOUNCED":          "This section lists the optional IKE features announced in the exchange.",
	"VENDOR IDS":                  "This section lists the vendor IDs the client sent. They name its software or the features it supports.",
	"SECURITY TYPES":              "This section lists the ways the server offers to log in and protect the session.",
	"ORACLE NET LISTENER":         "This section shows what the Oracle Net listener on this port said, and what protects connections to it.",
	"OTHER SIGNALS":               "This section lists other things the client's first message shows about it.",
	"EXTENSIONS SENT":             "This section lists the TLS extensions in the client's first message, in the order sent.",
	"CONVERSATION BEFORE TLS":     "This section shows what the client and Clavesight said to each other before TLS started.",
	"HTTPS REQUEST":               "A web server can send visitors to another address, which may need scanning too.",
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
