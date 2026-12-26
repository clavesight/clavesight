package goprog

// The older behaviours a Go program can still allow, from the version of Go it was
// built with and its GODEBUG settings.

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// allowed is the status of a behaviour the program has.
const allowed = "allowed"

// weakness is one older behaviour a GODEBUG setting can bring back.
type weakness struct {
	name      string
	key       string // the GODEBUG setting
	weakValue string // the value that allows it
	fixedIn   int    // the Go version that stopped allowing it by default
	// removedIn is the Go version that removed the setting (0: not removed).
	// From Go 1.27 a program does not even start with one set to its old value.
	removedIn  int
	primitives []string
	// oldTLS is a behaviour of TLS 1.2 and older. It goes with them, and in FIPS mode.
	oldTLS bool
}

// weaknesses are the crypto/tls and crypto/x509 defaults checked, from
// Go's GODEBUG history (go.dev/doc/godebug).
var weaknesses = []weakness{
	{name: "TLS 1.0 and 1.1 as a server", key: "tls10server", weakValue: "1", fixedIn: 22, removedIn: 27, primitives: []string{"TLS-1.0"}, oldTLS: true},
	{name: "RSA key exchange (TLS_RSA cipher suites)", key: "tlsrsakex", weakValue: "1", fixedIn: 22, removedIn: 27, primitives: []string{"RSA-key-transport"}, oldTLS: true},
	{name: "3DES cipher suites", key: "tls3des", weakValue: "1", fixedIn: 23, removedIn: 27, primitives: []string{"3DES"}, oldTLS: true},
	{name: "SHA-1 certificate signatures", key: "x509sha1", weakValue: "1", fixedIn: 18, removedIn: 24, primitives: []string{"SHA-1"}},
	// The server's (or client's) signature on a TLS 1.2 handshake, not a
	// certificate's. TLS 1.3 has no SHA-1.
	{name: "SHA-1 signatures in TLS 1.2", key: "tlssha1", weakValue: "1", fixedIn: 25, primitives: []string{"SHA-1"}, oldTLS: true},
	{name: "RSA keys under 1024 bits", key: "rsa1024min", weakValue: "0", fixedIn: 24, primitives: []string{"RSA-below-1024"}},
}

// checks works out each weakness: allowed if the program's Go version is
// older than the fix, or its default GODEBUG brings it back. noOldTLS is a setting that
// switches off those of old TLS, whatever else is set: "" if there is none.
func checks(version int, godebug map[string]string, noOldTLS string) []settingreport.Check {
	list := []settingreport.Check{}
	for _, w := range weaknesses {
		check := settingreport.Check{Name: w.name, Status: "disabled", Primitives: w.primitives}
		value, set := godebug[w.key]
		switch {
		case w.oldTLS && noOldTLS != "":
			check.Setting = noOldTLS
		case version < w.fixedIn:
			check.Status = allowed
			check.Setting = "Go 1." + strconv.Itoa(version) + " default"
		case set && value == w.weakValue && (w.removedIn == 0 || version < w.removedIn):
			check.Status = allowed
			check.Setting = w.key + "=" + value
		case set:
			check.Setting = w.key + "=" + value
		default:
			check.Setting = "Go 1." + strconv.Itoa(version) + " default"
		}
		list = append(list, check)
	}
	return list
}

// parseGODEBUG splits "a=1,b=0".
func parseGODEBUG(text string) map[string]string {
	values := map[string]string{}
	for _, item := range strings.Split(text, ",") {
		if key, value, found := strings.Cut(strings.TrimSpace(item), "="); found {
			values[key] = value
		}
	}
	return values
}
