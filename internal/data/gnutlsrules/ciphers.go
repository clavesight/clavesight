package gnutlsrules

// Which cipher suites of TLS 1.2 and older a priority string or a settings file allows. A
// suite is on if its key exchange, its encryption, its integrity check and a version that
// has it are all on. The rules were checked against what GnuTLS answers for some 100
// strings (testdata), and those of a file by connecting to gnutls-serv 3.8.14 (2026-12-25).

import (
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Suite is one cipher suite.
type Suite struct {
	ID     uint16
	Cipher string // its encryption, as a priority string names it: "AES-128-CBC"

	name          string // GnuTLS's own name, "TLS_RSA_AES_128_CBC_SHA1"
	version       string // the lowest that has it: "TLS1.0" or "TLS1.2"
	exchange, mac string // as Cipher
}

// suites is cipherTable, read once.
var suites = sync.OnceValue(func() []Suite {
	list := []Suite{}
	for _, line := range strings.Split(strings.TrimSpace(cipherTable), "\n") {
		f := strings.Fields(line)
		id, _ := strconv.ParseUint(f[0], 16, 16)
		list = append(list, Suite{ID: uint16(id), name: f[1], version: f[2], exchange: f[3], Cipher: f[4], mac: f[5]})
	}
	return list
})

// The names that a priority string may have for each kind of algorithm, beside those in
// cipherTable. They are of suites that are not in it, or of none.
var (
	moreExchanges = []string{"DHE-DSS", "PSK", "RSA-PSK", "DHE-PSK", "ECDHE-PSK", "ANON-DH", "ANON-ECDH", "SRP", "SRP-RSA", "SRP-DSS", "VKO-GOST-12", "RSA-EXPORT"}
	moreCiphers   = []string{"AES-192-CBC", "AES-192-GCM", "CAMELLIA-192-CBC", "GOST28147-TC26Z-CNT", "DES-CBC", "RC2-40"}
	moreMACs      = []string{"SHA512", "SHA224", "GOST28147-TC26Z-IMIT"}
	otherWords    = []string{"VERS-", "GROUP-", "CURVE-", "SIGN-", "COMP-", "CTYPE-", "GOST"} // how those about anything else start
)

// GnuTLS's own encryption and integrity checks: those of NORMAL, and of the sets that
// start at 192 bits.
var (
	usualExchanges = []string{"ECDHE-ECDSA", "ECDHE-RSA", "RSA", "DHE-RSA"}
	strongCiphers  = []string{"AES-256-GCM", "CHACHA20-POLY1305", "AES-256-CCM", "AES-256-CBC"}
	usualCiphers   = append([]string{"AES-128-GCM", "AES-128-CCM", "AES-128-CBC"}, strongCiphers...)
	usualMACs      = []string{"SHA1", "AEAD"}
	oldVersions    = []string{"TLS1.0", "TLS1.1", "TLS1.2"}
)

// selection is what is on.
type selection struct {
	exchanges, ciphers, macs, versions map[string]bool

	// chosen says that something was said about the cipher suites. "NORMAL" with only a
	// group or a version changed leaves them as they are with no setting at all.
	chosen bool
}

// set makes a set of names.
func set(names ...string) map[string]bool {
	on := map[string]bool{}
	for _, name := range names {
		on[name] = true
	}
	return on
}

// startingAt gives what a named set has on; known is false if there is none of that name.
func startingAt(name string) (s selection, known bool) {
	s = selection{exchanges: set(usualExchanges...), ciphers: set(usualCiphers...), macs: set(usualMACs...), versions: set(oldVersions...), chosen: name != "NORMAL"}
	switch name {
	case "NORMAL", "PERFORMANCE", "SECURE", "SECURE128", "LEGACY":
	case "PFS":
		delete(s.exchanges, "RSA")
	case "SECURE192", "SECURE256":
		s.ciphers, s.macs = set(strongCiphers...), set("AEAD")
	case "SUITEB128":
		s = selection{exchanges: set("ECDHE-ECDSA"), ciphers: set("AES-128-GCM", "AES-256-GCM"), macs: set("AEAD"), versions: set("TLS1.2"), chosen: true}
	case "SUITEB192":
		s = selection{exchanges: set("ECDHE-ECDSA"), ciphers: set("AES-256-GCM"), macs: set("AEAD"), versions: set("TLS1.2"), chosen: true}
	case "NONE":
		s = selection{exchanges: set(), ciphers: set(), macs: set(), versions: set(), chosen: true}
	default:
		return selection{}, false
	}
	return s, true
}

// change puts names on, or takes them off. all is what a word that ends in "ALL" puts on;
// it takes everything off.
func change(names map[string]bool, name string, all []string, on bool) {
	switch {
	case strings.HasSuffix(name, "ALL") && on:
		for _, one := range all {
			names[one] = true
		}
	case strings.HasSuffix(name, "ALL"):
		clear(names)
	case on:
		names[name] = true
	default:
		delete(names, name)
	}
}

// inTable says whether some suite of the table passes a test.
func inTable(is func(Suite) bool) bool { return slices.ContainsFunc(suites(), is) }

// apply does what a word after the set says. It is false for one that GnuTLS does not know,
// which makes it refuse the whole string.
func (s *selection) apply(word string) bool {
	if strings.HasPrefix(word, "%") {
		return true // a switch, for something else
	}
	if word == "" || !strings.ContainsRune("+-!", rune(word[0])) {
		return false
	}
	on, name := word[0] == '+', word[1:]
	version, isVersion := strings.CutPrefix(name, "VERS-")
	switch {
	case isVersion:
		if !strings.Contains(version, "DTLS") {
			change(s.versions, version, oldVersions, on)
		}
		return true
	case name == "KX-ALL" || slices.Contains(moreExchanges, name) || inTable(func(c Suite) bool { return c.exchange == name }):
		change(s.exchanges, name, usualExchanges, on)
	case name == "CIPHER-ALL" || slices.Contains(moreCiphers, name) || inTable(func(c Suite) bool { return c.Cipher == name }):
		change(s.ciphers, name, usualCiphers, on)
	case name == "MAC-ALL" || slices.Contains(moreMACs, name) || inTable(func(c Suite) bool { return c.mac == name }):
		change(s.macs, name, usualMACs, on)
	default:
		if more, isSet := startingAt(name); isSet && on { // adds its encryption, and no key exchange
			for cipher := range more.ciphers {
				s.ciphers[cipher] = true
			}
			for mac := range more.macs {
				s.macs[mac] = true
			}
			break
		}
		return slices.ContainsFunc(otherWords, func(start string) bool { return strings.HasPrefix(name, start) })
	}
	s.chosen = true
	return true
}

// selected reads a priority string. known is false for one that GnuTLS refuses, and for one
// that starts from a list that is kept elsewhere ("@SYSTEM").
func selected(value string) (s selection, known bool) {
	words := split(value)
	s, known = startingAt(words[0])
	for _, word := range words[1:] {
		known = known && s.apply(word)
	}
	return s, known
}

// allows says whether a suite is on, whatever the versions.
func (s selection) allows(c Suite) bool {
	return s.exchanges[c.exchange] && s.ciphers[c.Cipher] && s.macs[c.mac]
}

// usable are the suites that are on and that a version that is on has.
func (s selection) usable() []Suite {
	found := []Suite{}
	for _, c := range suites() {
		if s.allows(c) && (s.versions["TLS1.2"] || c.version == "TLS1.0" && (s.versions["TLS1.0"] || s.versions["TLS1.1"])) {
			found = append(found, c)
		}
	}
	return found
}

// CiphersAllowed lists the suites that a priority string allows, in the order of their
// numbers. There are none for a string that says nothing about them, as they are then
// GnuTLS's own choice; nor for one that GnuTLS refuses, or that starts from a list kept
// elsewhere ("@SYSTEM").
func CiphersAllowed(value string) []Suite {
	s, known := selected(value)
	if !known || !s.chosen {
		return nil
	}
	return s.usable()
}

// IsPriority says whether a cipher list is a priority string, and not one of OpenSSL's: it
// starts with the name of one of GnuTLS's sets, or of a list kept elsewhere.
func IsPriority(value string) bool {
	first := split(value)[0]
	_, known := startingAt(first)
	return known || strings.HasPrefix(first, "@")
}

// FileCiphers lists the suites that a settings file allows for programs that make no choice
// of their own, as CiphersAllowed does. setting is the one that says so
// ("default-priority-string"). File has the rules, and its parameters.
//
// What the file disables is off for every program ("tls-disabled-kx = rsa").
func FileCiphers(settings []string, systemDefault bool) (setting string, allowed []Suite) {
	lists := map[string]string{}
	enabled, _ := startingAt("NONE")
	disabled := []string{}
	byList, choice := false, ""
	for _, line := range settings {
		name, value, _ := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		upper := strings.ToUpper(value)
		switch name = strings.ToLower(name); name {
		case "override-mode":
			byList = upper == "ALLOWLIST"
		case "default-priority-string":
			choice = value
		case "disabled-version":
			disabled = append(disabled, "-VERS-"+upper)
		case "enabled-version":
			enabled.apply("+VERS-" + upper)
		case "tls-disabled-kx", "tls-disabled-cipher", "tls-disabled-mac":
			disabled = append(disabled, "-"+upper)
		case "tls-enabled-kx", "tls-enabled-cipher", "tls-enabled-mac":
			enabled.apply("+" + upper)
		default:
			if strings.HasPrefix(name, "@") {
				lists[strings.ToUpper(name)] = value
			}
		}
	}
	setting = "default-priority-string"
	if choice == "" {
		if !systemDefault && !byList {
			return "", nil // GnuTLS's own choice
		}
		choice, setting = "@SYSTEM", "SYSTEM"
	}
	words := split(choice)
	s, known := selection{}, false
	switch {
	case words[0] == "@SYSTEM" && byList:
		s, known, setting = enabled, true, "tls-enabled-cipher"
	case lists[words[0]] != "":
		s, known = selected(lists[words[0]])
	default:
		s, known = startingAt(words[0])
	}
	for _, word := range words[1:] {
		known = known && s.apply(word)
	}
	if !known || !s.chosen {
		return "", nil
	}
	for _, word := range disabled {
		s.apply(word)
	}
	return setting, s.usable()
}
