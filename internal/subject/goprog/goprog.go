// Package goprog reads programs written in Go, found by the disk search.
//
// Go programs carry their own TLS (crypto/tls) instead of using the
// system's OpenSSL, so the system's settings do not apply to them. What
// their TLS does depends on:
//
//   - the Go version they were built with (crypto/tls gained post-quantum
//     key exchange in Go 1.23, as the pre-standard Kyber draft, and the
//     standard ML-KEM, X25519MLKEM768, in Go 1.24);
//   - their default GODEBUG settings, which Go records in the program.
//     A program whose go.mod names an older Go version keeps that
//     version's behaviour: Docker built with Go 1.24 still has
//     "tlsmlkem=0" (no ML-KEM) and "tls10server=1" (TLS 1.0 allowed).
//
// Go writes both into every program it builds, and the standard library
// reads them (debug/buildinfo) without running the program. Whether the
// program uses crypto/tls at all is seen from its function names, which
// are kept even in stripped programs.
//
// The GODEBUG environment variable changes them when the program runs
// (abilities.go). So can the program's own TLS settings, which cannot be seen.
package goprog

import (
	"bytes"
	"debug/buildinfo"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Program is one Go program.
type Program struct {
	Path       string
	GoVersion  string // "go1.24.4"
	MainModule string // "github.com/docker/cli", if recorded
	Version    string // the main module's version, if recorded

	UsesTLS bool // crypto/tls is built in

	// RootList says the program carries Go's fallback list of root
	// certificates (the golang.org/x/crypto/x509roots/fallback module).
	RootList bool

	DefaultGODEBUG string   // as recorded, for example "tlsmlkem=0,tls10server=1"
	CryptoModules  []string // modules built in that look like cryptography, "path version"

	// FIPSModule is the version of Go's own FIPS 140-3 module it was built
	// with, and BoringCrypto true for the older FIPS build.
	FIPSModule   string
	BoringCrypto bool

	// OpenSSL says that Red Hat's Go built it to use the system's OpenSSL.
	OpenSSL bool
}

// redHat is in the version of Go that Red Hat's own builds record: "go1.26.3 (Red
// Hat 1.26.3-4.el10)".
const redHat = "Red Hat"

// openSSLPackage is in the function names of a program that Red Hat's Go built to
// use OpenSSL: the package that calls it. Red Hat did so up to Go 1.26, for every
// program built with cgo. From 1.27 its Go uses Go's own FIPS module.
const openSSLPackage = "vendor/github.com/golang-fips/openssl"

// minimumSize leaves out small files: the smallest Go program is over a
// megabyte.
const minimumSize = 1 << 20

// maximumSize leaves out files too large to search for crypto/tls.
const maximumSize = 1 << 30

// Read reads a file that may be a Go program. isGo is false if it is not
// one (most files).
func Read(path string) (program Program, isGo bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < minimumSize || info.Size() > maximumSize {
		return Program{}, false
	}
	file, err := regularfile.Open(path)
	if err != nil {
		return Program{}, false
	}
	defer file.Close()
	build, err := buildinfo.Read(file)
	if err != nil {
		return Program{}, false
	}

	program = describe(path, build)
	program.UsesTLS = containsText(path, []byte("crypto/tls.(*Conn)"))
	if strings.Contains(build.GoVersion, redHat) {
		program.OpenSSL = containsText(path, []byte(openSSLPackage))
	}
	return program, true
}

// describe gives what a program's build information says of it.
func describe(path string, build *buildinfo.BuildInfo) Program {
	program := Program{
		Path: path, GoVersion: build.GoVersion, MainModule: build.Main.Path, Version: build.Main.Version,
		CryptoModules: []string{},
	}
	settings := map[string]string{}
	for _, setting := range build.Settings {
		settings[setting.Key] = setting.Value
	}
	program.DefaultGODEBUG = settings["DefaultGODEBUG"]
	for _, module := range build.Deps {
		if strings.HasPrefix(module.Path, "golang.org/x/crypto/x509roots/") {
			program.RootList = true
		}
		if looksLikeCrypto(module.Path) {
			program.CryptoModules = append(program.CryptoModules, strings.TrimSpace(module.Path+" "+module.Version))
		}
	}

	// FIPS modes: Go's own FIPS 140-3 module (Go 1.24 and later) and the
	// older BoringCrypto build.
	if fips := settings["GOFIPS140"]; fips != "" && fips != "off" {
		program.FIPSModule = fips
	}
	if strings.Contains(settings["GOEXPERIMENT"], "boringcrypto") || strings.Contains(build.GoVersion, "X:boringcrypto") {
		program.BoringCrypto = true
	}
	return program
}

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
}

// weaknesses are the crypto/tls and crypto/x509 defaults checked, from
// Go's GODEBUG history (go.dev/doc/godebug).
var weaknesses = []weakness{
	{name: "TLS 1.0 and 1.1 as a server", key: "tls10server", weakValue: "1", fixedIn: 22, removedIn: 27, primitives: []string{"TLS-1.0"}},
	{name: "RSA key exchange (TLS_RSA cipher suites)", key: "tlsrsakex", weakValue: "1", fixedIn: 22, removedIn: 27, primitives: []string{"RSA-key-transport"}},
	{name: "3DES cipher suites", key: "tls3des", weakValue: "1", fixedIn: 23, removedIn: 27, primitives: []string{"3DES"}},
	{name: "SHA-1 certificate signatures", key: "x509sha1", weakValue: "1", fixedIn: 18, removedIn: 24, primitives: []string{"SHA-1"}},
	// The server's (or client's) signature on a TLS 1.2 handshake, not a
	// certificate's. TLS 1.3 has no SHA-1.
	{name: "SHA-1 signatures in TLS 1.2", key: "tlssha1", weakValue: "1", fixedIn: 25, primitives: []string{"SHA-1"}},
	{name: "RSA keys under 1024 bits", key: "rsa1024min", weakValue: "0", fixedIn: 24, primitives: []string{"RSA-below-1024"}},
}

// checks works out each weakness: allowed if the program's Go version is
// older than the fix, or its default GODEBUG brings it back.
func checks(version int, godebug map[string]string) []settingreport.Check {
	list := []settingreport.Check{}
	for _, w := range weaknesses {
		check := settingreport.Check{Name: w.name, Status: "disabled", Primitives: w.primitives}
		value, set := godebug[w.key]
		switch {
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

// cryptoModuleWords pick out modules that look like cryptography.
var cryptoModuleWords = []string{"crypto", "circl", "mlkem", "kyber", "tls", "openssl", "boring", "jose", "jwt", "pkcs", "x509", "ssh", "bcrypt", "nacl"}

func looksLikeCrypto(modulePath string) bool {
	lower := strings.ToLower(modulePath)
	for _, word := range cryptoModuleWords {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

// containsText searches a file for some bytes, a megabyte at a time.
func containsText(path string, text []byte) bool {
	file, err := regularfile.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	buffer := make([]byte, 1<<20+len(text))
	kept := 0 // bytes carried over from the last block, so a match across two blocks is found
	for {
		n, err := io.ReadFull(file, buffer[kept:])
		if bytes.Contains(buffer[:kept+n], text) {
			return true
		}
		if err != nil {
			return false
		}
		kept = copy(buffer, buffer[kept+n-len(text):kept+n])
	}
}
