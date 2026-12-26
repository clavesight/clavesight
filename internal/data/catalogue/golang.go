package catalogue

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// The primitives for a Go program's post-quantum key exchange.
const (
	GoWithout = "Go-TLS-no-post-quantum" // nothing post-quantum offered
	GoMLKEM   = "Go-TLS-ML-KEM"          // X25519MLKEM768 offered
	// A Go 1.23 program offers the Kyber draft: the existing primitive
	// (non-compliant in the built-in policy) is used.
	GoKyberDraft = "Kyber-draft"
)

// GoVersion reads "go1.24.4" (or "go1.22.5 X:boringcrypto") as 24.
func GoVersion(goVersion string) (minor int, known bool) {
	fields := strings.Fields(goVersion)
	if len(fields) == 0 {
		return 0, false
	}
	text, found := strings.CutPrefix(fields[0], "go1.")
	if !found {
		return 0, false // "devel …" and the like
	}
	// The digits at the start: "24.4" and "25rc1" give 24 and 25.
	digits := 0
	for digits < len(text) && text[digits] >= '0' && text[digits] <= '9' {
		digits++
	}
	n, err := strconv.Atoi(text[:digits])
	return n, err == nil
}

// GoHasMLKEM says whether a Go version's crypto/tls has ML-KEM, which is then
// on unless a GODEBUG setting switches it off.
func GoHasMLKEM(minor int) bool { return minor >= 24 }

// GoFIPSWithoutMLKEM says whether these GODEBUG settings put a version of Go in
// its FIPS 140-3 mode and that version then has no ML-KEM. Tried with 1.24.4,
// 1.25.11, 1.26.4 and 1.27.5: the mode leaves ML-KEM out in 1.24. In 1.25 only the
// strictest one ("only") stops it, as X25519, the other half of the group, is then
// refused. From 1.26 every mode has it.
func GoFIPSWithoutMLKEM(minor int, godebug map[string]string) bool {
	switch godebug["fips140"] {
	case "on", "debug":
		return minor == 24
	case "only":
		return minor == 24 || minor == 25
	}
	return false
}

// GoOnlyPostQuantum gives the setting ("tlskex=pq") that has a version of Go accept nothing
// but post-quantum key exchange, and GoOnlyTLS13 one that switches TLS 1.2 and older off: that
// one, or "tlsauth=pq", for post-quantum certificates alone. "" if there is none.
//
// Go 1.28 brought both, and so did 1.26.12 and 1.27.5; to an older one they mean nothing.
// Tried with 1.24.4, 1.26.4, 1.26.12 and 1.27.5 on 2026-12-26. A program that also has ML-KEM
// switched off ("tlsmlkem=0", the default where go.mod names an old Go) then accepts nothing.
func GoOnlyPostQuantum(goVersion string, godebug map[string]string) string {
	if godebug["tlskex"] == "pq" && goHasPolicies(goVersion) {
		return "tlskex=pq"
	}
	return ""
}

// GoOnlyTLS13: see GoOnlyPostQuantum.
func GoOnlyTLS13(goVersion string, godebug map[string]string) string {
	if setting := GoOnlyPostQuantum(goVersion, godebug); setting != "" {
		return setting
	}
	if godebug["tlsauth"] == "pq" && goHasPolicies(goVersion) {
		return "tlsauth=pq"
	}
	return ""
}

// goHasPolicies says whether a version of Go knows "tlskex" and "tlsauth".
func goHasPolicies(goVersion string) bool {
	minor, known := GoVersion(goVersion)
	if !known {
		return false
	}
	number := strings.TrimPrefix(strings.Fields(goVersion)[0], "go")
	switch minor {
	case 26:
		return vercmp.AtLeast(number, 1, 26, 12)
	case 27:
		return vercmp.AtLeast(number, 1, 27, 5)
	}
	return minor >= 28
}

// GoFIPSMode gives the setting ("fips140=on") that puts a version of Go in its FIPS 140-3
// mode, "" if none does. Its TLS then has no version before 1.2, no RSA key exchange, no 3DES
// and no SHA-1.
func GoFIPSMode(minor int, godebug map[string]string) string {
	switch mode := godebug["fips140"]; mode {
	case "on", "only", "debug":
		if minor >= 24 {
			return "fips140=" + mode
		}
	}
	return ""
}

// GoTLS says what post-quantum key exchange crypto/tls offers in a program
// built with a version of Go and run with these GODEBUG settings: a
// capability, "" if there is none, and a primitive.
func GoTLS(minor int, godebug map[string]string) (capability, primitive string) {
	switch {
	case GoFIPSWithoutMLKEM(minor, godebug):
		return "", GoWithout
	case GoHasMLKEM(minor) && godebug["tlsmlkem"] != "0":
		return HybridGroup + " key exchange", GoMLKEM
	case minor == 23 && godebug["tlskyber"] != "0":
		return "X25519Kyber768Draft00 (pre-standard Kyber draft)", GoKyberDraft
	}
	return "", GoWithout
}

// GoWeaker says whether primitive a offers less than b.
func GoWeaker(a, b string) bool {
	order := []string{GoWithout, GoKyberDraft, GoMLKEM}
	return slices.Index(order, a) < slices.Index(order, b)
}

func goPrimitives() []string { return []string{GoWithout, GoMLKEM} } // Kyber-draft comes from the TLS scan's list
