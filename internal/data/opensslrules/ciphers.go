package opensslrules

// Cipher lists ("HIGH:!aNULL:!MD5"), which choose the cipher suites of TLS 1.2 and older.
// Those of TLS 1.3 are chosen by a list of their own.
//
// The rules are those of the manual page openssl-ciphers(1). They were checked against
// what OpenSSL 1.1.1 and 3.5 answer for some 130 lists (testdata).

import (
	"strconv"
	"strings"
	"sync"
)

// Cipher is one cipher suite, as OpenSSL describes it.
type Cipher struct {
	ID   uint16
	Name string // OpenSSL's own name, "ECDHE-RSA-AES128-SHA"

	version        string // the lowest that has it: "SSLv3", "TLSv1", "TLSv1.2"
	exchange       string // "ECDH", "DH", "RSA", "PSK", "ECDHEPSK", "SRP" ...
	authentication string // "RSA", "ECDSA", "DSS", "PSK", "SRP", "None"
	encryption     string // "AESGCM(128)", "3DES(168)", "None"
	integrity      string // "AEAD", "SHA1", "SHA256", "SHA384", "MD5"
}

// Old says whether many builds of OpenSSL leave the suite out: RC4, 3DES, IDEA and SEED.
func (c Cipher) Old() bool {
	switch c.Encryption() {
	case "RC4", "3DES", "IDEA", "SEED":
		return true
	}
	return false
}

// NeedsSharedSecret says whether the suite works only where client and server have been
// given a secret or password beforehand (PSK, SRP).
func (c Cipher) NeedsSharedSecret() bool {
	return strings.HasSuffix(c.exchange, "PSK") || c.exchange == "SRP"
}

// NeedsGroup says whether the suite takes its key exchange from the list of groups (ECDHE).
func (c Cipher) NeedsGroup() bool { return strings.HasPrefix(c.exchange, "ECDH") }

// NeedsDSA says whether it works only with a DSA certificate, which hardly any server has.
func (c Cipher) NeedsDSA() bool { return c.authentication == "DSS" }

// Encryption is the encryption without the key's size: "AESGCM", "RC4".
func (c Cipher) Encryption() string {
	name, _, _ := strings.Cut(c.encryption, "(")
	return name
}

// bits is the strength OpenSSL gives it for the security level: the size of the key, but
// 112 for 3DES, 80 for RC4 and 64 for AES with a check of 8 bytes (all as in OpenSSL 3).
func (c Cipher) bits() int {
	switch c.Encryption() {
	case "None":
		return 0
	case "3DES":
		return 112
	case "RC4":
		return 80
	case "AESCCM8":
		return 64
	}
	return c.keySize()
}

// keySize is the size of the encryption's key in bits.
func (c Cipher) keySize() int {
	_, size, _ := strings.Cut(strings.TrimSuffix(c.encryption, ")"), "(")
	bits, _ := strconv.Atoi(size)
	return bits
}

// ciphers is cipherTable, read once.
var ciphers = sync.OnceValue(func() []Cipher {
	list := []Cipher{}
	for _, line := range strings.Split(strings.TrimSpace(cipherTable), "\n") {
		f := strings.Fields(line)
		id, _ := strconv.ParseUint(f[0], 16, 16)
		list = append(list, Cipher{ID: uint16(id), Name: f[1], version: f[2], exchange: f[3], authentication: f[4], encryption: f[5], integrity: f[6]})
	}
	return list
})

// is says whether a suite has any of these encryption algorithms.
func (c Cipher) is(algorithms ...string) bool {
	for _, algorithm := range algorithms {
		if c.Encryption() == algorithm {
			return true
		}
	}
	return false
}

// cipherWords are the words that stand for a group of suites. OpenSSL tells capitals from
// small letters in them.
var cipherWords = map[string]func(Cipher) bool{
	"ALL":                 func(c Cipher) bool { return !c.is("None") },
	"COMPLEMENTOFALL":     func(c Cipher) bool { return c.is("None") },
	"COMPLEMENTOFDEFAULT": notInDefault,
	"HIGH":                func(c Cipher) bool { return !c.is("None") && !c.Old() },
	"MEDIUM":              Cipher.Old,
	"FIPS":                func(c Cipher) bool { return c.is("AES", "AESGCM", "AESCCM", "3DES") && c.integrity != "MD5" },

	"kRSA":      exchangeIs("RSA"),
	"RSA":       exchangeIs("RSA"),
	"kDHE":      exchangeIs("DH"),
	"kEDH":      exchangeIs("DH"),
	"DH":        exchangeIs("DH"),
	"kECDHE":    exchangeIs("ECDH"),
	"kEECDH":    exchangeIs("ECDH"),
	"ECDH":      exchangeIs("ECDH"),
	"DHE":       func(c Cipher) bool { return c.exchange == "DH" && c.authentication != "None" },
	"EDH":       func(c Cipher) bool { return c.exchange == "DH" && c.authentication != "None" },
	"ECDHE":     func(c Cipher) bool { return c.exchange == "ECDH" && c.authentication != "None" },
	"EECDH":     func(c Cipher) bool { return c.exchange == "ECDH" && c.authentication != "None" },
	"ADH":       func(c Cipher) bool { return c.exchange == "DH" && c.authentication == "None" },
	"AECDH":     func(c Cipher) bool { return c.exchange == "ECDH" && c.authentication == "None" },
	"PSK":       func(c Cipher) bool { return strings.HasSuffix(c.exchange, "PSK") },
	"kPSK":      exchangeIs("PSK"),
	"kRSAPSK":   exchangeIs("RSAPSK"),
	"kDHEPSK":   exchangeIs("DHEPSK"),
	"kECDHEPSK": exchangeIs("ECDHEPSK"),
	"SRP":       exchangeIs("SRP"),
	"kSRP":      exchangeIs("SRP"),

	"aRSA":   authenticationIs("RSA"),
	"aECDSA": authenticationIs("ECDSA"),
	"ECDSA":  authenticationIs("ECDSA"),
	"aDSS":   authenticationIs("DSS"),
	"DSS":    authenticationIs("DSS"),
	"aPSK":   authenticationIs("PSK"),
	"aSRP":   authenticationIs("SRP"),
	"aNULL":  authenticationIs("None"),

	"eNULL":       func(c Cipher) bool { return c.is("None") },
	"NULL":        func(c Cipher) bool { return c.is("None") },
	"AES":         func(c Cipher) bool { return c.is("AES", "AESGCM", "AESCCM", "AESCCM8") },
	"AES128":      func(c Cipher) bool { return c.is("AES", "AESGCM", "AESCCM", "AESCCM8") && c.keySize() == 128 },
	"AES256":      func(c Cipher) bool { return c.is("AES", "AESGCM", "AESCCM", "AESCCM8") && c.keySize() == 256 },
	"AESGCM":      func(c Cipher) bool { return c.is("AESGCM") },
	"AESCCM":      func(c Cipher) bool { return c.is("AESCCM", "AESCCM8") },
	"AESCCM8":     func(c Cipher) bool { return c.is("AESCCM8") },
	"CHACHA20":    func(c Cipher) bool { return c.is("CHACHA20/POLY1305") },
	"CAMELLIA":    func(c Cipher) bool { return c.is("Camellia") },
	"CAMELLIA128": func(c Cipher) bool { return c.is("Camellia") && c.keySize() == 128 },
	"CAMELLIA256": func(c Cipher) bool { return c.is("Camellia") && c.keySize() == 256 },
	"ARIA":        func(c Cipher) bool { return c.is("ARIAGCM") },
	"ARIAGCM":     func(c Cipher) bool { return c.is("ARIAGCM") },
	"ARIA128":     func(c Cipher) bool { return c.is("ARIAGCM") && c.keySize() == 128 },
	"ARIA256":     func(c Cipher) bool { return c.is("ARIAGCM") && c.keySize() == 256 },
	"CBC":         func(c Cipher) bool { return c.is("AES", "Camellia", "3DES", "IDEA", "SEED") }, // from 3.0
	"3DES":        func(c Cipher) bool { return c.is("3DES") },
	"RC4":         func(c Cipher) bool { return c.is("RC4") },
	"IDEA":        func(c Cipher) bool { return c.is("IDEA") },
	"SEED":        func(c Cipher) bool { return c.is("SEED") },

	"MD5":    integrityIs("MD5"),
	"SHA":    integrityIs("SHA1"),
	"SHA1":   integrityIs("SHA1"),
	"SHA256": integrityIs("SHA256"),
	"SHA384": integrityIs("SHA384"),

	"SSLv3":   versionIs("SSLv3"),
	"TLSv1":   versionIs("TLSv1"),
	"TLSv1.0": versionIs("TLSv1"),
	"TLSv1.2": versionIs("TLSv1.2"),
}

func exchangeIs(name string) func(Cipher) bool {
	return func(c Cipher) bool { return c.exchange == name }
}
func authenticationIs(name string) func(Cipher) bool {
	return func(c Cipher) bool { return c.authentication == name }
}
func integrityIs(name string) func(Cipher) bool {
	return func(c Cipher) bool { return c.integrity == name }
}
func versionIs(name string) func(Cipher) bool {
	return func(c Cipher) bool { return c.version == name }
}

// notInDefault says whether "DEFAULT" leaves out a suite that "ALL" has.
func notInDefault(c Cipher) bool {
	return !c.is("None") && (c.Old() || c.is("AESCCM", "AESCCM8", "ARIAGCM", "Camellia") || c.authentication == "None" || c.authentication == "DSS")
}

// suiteB are the words for the two suites of Suite B. One counts only at the very start
// of a list, and the rest of the list is then ignored.
var suiteB = map[string][]uint16{"SUITEB128": {0xC02B, 0xC02C}, "SUITEB128ONLY": {0xC02B}, "SUITEB128C2": {0xC02B, 0xC02C}, "SUITEB192": {0xC02C}}

// Allowed is a suite that a list allows.
type Allowed struct {
	Cipher
	// Named says the list asks for the suite by its own name, or by that of its
	// encryption ("RC4", "MEDIUM"), and not only by a wide word such as "ALL". It
	// tells whether an Old suite was meant.
	Named bool
}

// CiphersAllowed lists the suites of TLS 1.2 and older that a cipher list allows, by
// OpenSSL's rules and in the order of their numbers. known is false for a list whose
// meaning is not in it (a variable, or "PROFILE=SYSTEM", the machine's crypto policy).
//
// IANA names ("TLS_RSA_WITH_AES_128_CBC_SHA") are understood where ianaName knows
// them; it gives a suite's number. The words "[A|B]" of BoringSSL, which are
// alternatives of equal rank, are read as "A:B".
func CiphersAllowed(list string, ianaName func(string) (uint16, bool)) (allowed []Allowed, known bool) {
	list = strings.TrimSpace(list)
	if strings.Contains(list, "$") || strings.Contains(list, "PROFILE=") {
		return nil, false
	}
	first, _, _ := strings.Cut(list, ":")
	if ids, is := suiteB[first]; is {
		for _, c := range ciphers() {
			for _, id := range ids {
				if c.ID == id {
					allowed = append(allowed, Allowed{Cipher: c, Named: true})
				}
			}
		}
		return allowed, true
	}

	all := ciphers()
	on, killed, named := make([]bool, len(all)), make([]bool, len(all)), make([]bool, len(all))
	level := 1 // the lowest that any release has as its default
	if rest, is := strings.CutPrefix(list, "DEFAULT"); is && (rest == "" || strings.ContainsAny(rest[:1], ":@ ,;")) {
		for i, c := range all {
			on[i] = !c.is("None") && !notInDefault(c)
		}
		list = rest
	}
	list = strings.ReplaceAll(list, "@", ":@") // "DEFAULT@SECLEVEL=0" has no colon
	for _, word := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(":,; \t[]|", r) }) {
		if command, is := strings.CutPrefix(word, "@"); is {
			number, isLevel := strings.CutPrefix(command, "SECLEVEL=")
			value, err := strconv.Atoi(number)
			switch {
			case command == "STRENGTH": // order only
			case isLevel && err == nil && value >= 0 && value <= 5:
				level = value
			default:
				return nil, true // OpenSSL refuses the whole list
			}
			continue
		}
		sign := byte(0)
		if strings.ContainsRune("!-+", rune(word[0])) {
			sign, word = word[0], word[1:]
		}
		if word == "" || strings.HasSuffix(word, "+") {
			return nil, true // refused too
		}
		matches, byName := wordMatches(word, ianaName)
		for i, c := range all {
			if !matches(c) {
				continue
			}
			switch sign {
			case '!':
				on[i], killed[i] = false, true
			case '-':
				on[i], named[i] = false, false
			case '+': // moves it to the end
			default:
				on[i] = !killed[i]
				named[i] = named[i] || byName
			}
		}
	}
	for i, c := range all {
		if on[i] && c.passes(level) {
			allowed = append(allowed, Allowed{Cipher: c, Named: named[i]})
		}
	}
	return allowed, true
}

// wordMatches says which suites a word stands for: a group, a suite's name, or several
// joined with "+", which have to hold together. A word OpenSSL does not know matches
// nothing. byName says it is about particular suites or an old algorithm (Allowed.Named).
func wordMatches(word string, ianaName func(string) (uint16, bool)) (matches func(Cipher) bool, byName bool) {
	tests := []func(Cipher) bool{}
	for _, part := range strings.Split(word, "+") {
		test, group := cipherWords[part]
		if !group {
			byName = true
			id, iana := ianaName(part)
			test = func(c Cipher) bool { return c.Name == part || iana && c.ID == id }
		}
		switch part {
		case "RC4", "3DES", "IDEA", "SEED", "MEDIUM":
			byName = true
		}
		tests = append(tests, test)
	}
	return func(c Cipher) bool {
		for _, test := range tests {
			if !test(c) {
				return false
			}
		}
		return true
	}, byName
}

// levelBits is the least strength at each security level.
var levelBits = []int{0, 80, 112, 128, 192, 256}

// passes says whether a security level lets a suite be used (ssl_security_default_callback
// in OpenSSL's ssl_cert.c). "openssl ciphers" lists a suite all the same.
func (c Cipher) passes(level int) bool {
	switch {
	case level == 0:
		return true
	case c.bits() < levelBits[level], c.authentication == "None", c.integrity == "MD5":
		return false
	case level >= 3 && !strings.HasPrefix(c.exchange, "DH") && !strings.HasPrefix(c.exchange, "ECDH"):
		return false // no forward secrecy
	}
	return level < 4 || c.integrity != "SHA1"
}
