package output

import (
	"regexp"
	"strings"
)

// The web page draws the exact name of an algorithm in monospace: what is typed into a settings
// file or sent over the network, letter for letter ("aes256-gcm@openssh.com", "x25519",
// "TLS_AES_256_GCM_SHA384"). The general name in a description ("AES-256", "X25519", "RSA 4096
// bits") is a word like any other, and stays in the ordinary type (the rule agreed 2026-12-26).
//
// They are known by their form, as paths are, so that a new one of a known family needs nothing
// here. One that is missed is drawn in the ordinary type.
var exactName = regexp.MustCompile(`^[+^-]?(?:` + strings.Join([]string{
	// TLS: cipher suites, by their standard names and by OpenSSL's.
	`TLS_[A-Za-z0-9_]+_(?:SHA\d*|CCM|CCM_8|\*)`, `TLS_RSA_\*`,
	`(?:ECDHE|DHE|ECDH|ADH|AECDH|PSK|RSA-PSK)-[A-Z0-9-]*(?:SHA\d*|CCM8?|POLY1305)`, `(?:AES|CAMELLIA)(?:128|256)-[A-Z0-9-]*(?:SHA\d*|CCM8?)`,
	// TLS: groups. Windows writes some of them in its own way.
	`X25519_?MLKEM768|X25519Kyber768Draft00`, `(?i:secp\d+r1)_?MLKEM\d+`, `MLKEM\d+`, `x25519|x448|secp\d+[rk]1|prime256v1|ffdhe\d+|brainpoolP\d+[rt]1(?:tls13)?`, `NistP\d+`,
	// TLS: signature schemes, and Windows's.
	`(?:rsa|ecdsa|dsa)_[A-Za-z0-9_]*sha\d+`, `mldsa\d+|ed25519|ed448`, `ECDSA_P\d+`, `(?:RSA|DSA|ECDSA|RSAE-PSS|RSAPSS-PSS|RSA-PKCS1-LEGACY)/SHA\d+`, `ML-DSA:\d+/\w+`,
	// SSH.
	`(?:sk-)?(?:ssh-(?:ed25519|ed448|rsa|dss|mldsa)|ecdsa-sha2-|rsa-sha2-)[a-z0-9@.-]*`,
	`(?:curve(?:25519|448)|ecdh|diffie-hellman-group|mlkem\d+|sntrup\d+|hmac|umac|chacha20|3des|blowfish|arcfour)[a-z0-9]*-[a-z0-9@.-]+`,
	// SSH, IPsec, Kerberos and disk encryption: "aes256-ctr", "aes_gcm256-sha2_256-dh19".
	`(?:aes|camellia|3des)(?:_[a-z]+)?\d*(?:[a-z]+\d*)?(?:[_+-][a-z0-9@.]+)*`,
}, "|") + `)$`)

// notNames are words of the form that are none.
var notNames = map[string]bool{"aes": true, "camellia": true, "3des": true}

// nameRun is a stretch of text that could be a name, or a list of them as settings files have
// it, with nothing but a comma or colon between.
var nameRun = regexp.MustCompile(`[\w@.+^*/-]+(?:[,:][\w@.+^*/-]+)*`)

func isExactName(text string) bool { return exactName.MatchString(text) && !notNames[text] }

// markNames writes text for a web page, using escape for each piece, with the exact names in
// it drawn in monospace.
func markNames(text string, escape func(string) string) string {
	var out strings.Builder
	at := 0
	mark := func(start, end int) {
		out.WriteString(escape(text[at:start]))
		out.WriteString(`<span class="name">` + escape(text[start:end]) + `</span>`)
		at = end
	}
	for _, run := range nameRun.FindAllStringIndex(text, -1) {
		start, end := run[0], run[0]+len(strings.TrimRight(text[run[0]:run[1]], "."))
		// A list is drawn as one. If it has other words in it, each name is on its own.
		names, all := strings.FieldsFunc(text[start:end], func(r rune) bool { return r == ',' || r == ':' }), true
		for _, name := range names {
			all = all && isExactName(name)
		}
		if all && len(names) > 0 || isExactName(text[start:end]) { // Windows has names with a colon
			mark(start, end)
			continue
		}
		for _, name := range names {
			if isExactName(name) {
				mark(start, start+len(name))
			}
			start += len(name) + 1 // the comma or colon: there is one between any two (nameRun)
		}
	}
	out.WriteString(escape(text[at:]))
	return out.String()
}
