package libfiles

// This file finds the TLS and SSH of Erlang/OTP. Programs written in Erlang or
// Elixir (RabbitMQ, CouchDB) do not use OpenSSL's TLS: Erlang has its own,
// called "ssl", and its own SSH, called "ssh". OpenSSL does only the
// arithmetic, through Erlang's library "crypto".
//
// Each Erlang library is a folder with a description of itself:
//
//	lib/ssl-11.8.1/ebin/ssl.app                {application, ssl, [... {vsn, "11.8.1"}, ...
//	lib/crypto-5.11/priv/lib/crypto.so         (crypto.dll on Windows)
//
// The version does not settle whether there is ML-KEM. Erlang leaves out what
// its crypto was built without, and that takes OpenSSL 3.5: Erlang 29 on
// Ubuntu 24.04 (OpenSSL 3.0) offers classical groups only. crypto's file has the
// names of the algorithms it was built with, so it is asked. Checked with ten
// releases, 25 to 29, on OpenSSL 3.0 and 3.5 (2026-12-24).
//
// Not every program in Erlang uses Erlang's TLS: ejabberd's fast_tls is a
// library that uses OpenSSL's.

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// PartOfErlang is the description of both.
const PartOfErlang = "part of Erlang/OTP"

// erlangApps are the descriptions read, by file name.
var erlangApps = map[string]struct {
	name string
	is   *regexp.Regexp
}{
	"ssl.app": {catalogue.ErlangTLS, regexp.MustCompile(`\{\s*application\s*,\s*ssl\s*,`)},
	"ssh.app": {catalogue.ErlangSSH, regexp.MustCompile(`\{\s*application\s*,\s*ssh\s*,`)},
}

var erlangVersion = regexp.MustCompile(`\{\s*vsn\s*,\s*"(\d+(?:\.\d+)*)"`)

// maxErlangApp is more than any description needs (ssl's is 4 KB).
const maxErlangApp = 1 << 20

// erlangMLKEM is the algorithm as Erlang's crypto names it.
var erlangMLKEM = []byte("mlkem768")

// IsErlangApp says whether a file may describe Erlang's TLS or SSH, by its name.
func IsErlangApp(path string) bool {
	_, known := erlangApps[filepath.Base(path)]
	return known && filepath.Base(filepath.Dir(path)) == "ebin"
}

// IdentifyErlang reads a file that IsErlangApp picked. found is false if it is
// something else with that name.
func IdentifyErlang(path string) (result Found, found bool, err error) {
	app := erlangApps[filepath.Base(path)]
	contents, err := regularfile.ReadLimit(path, maxErlangApp)
	if err != nil {
		return Found{}, false, err
	}
	version := erlangVersion.FindSubmatch(contents)
	if version == nil || !app.is.Match(contents) {
		return Found{}, false, nil
	}
	result = Found{Name: app.name, Version: string(version[1]), Path: path, Description: PartOfErlang}
	if there, known := cryptoHasMLKEM(filepath.Join(ErlangFolder(path), "lib")); known {
		result.saw(catalogue.MLKEM, there)
	}
	return result, true, nil
}

// ErlangFolder is the folder of the whole Erlang that a description is part of:
// "/usr/lib/erlang" for "/usr/lib/erlang/lib/ssl-11.8.1/ebin/ssl.app". The
// program that runs Erlang is in there too. It works on the text alone, so that
// a report made on Windows can be read elsewhere.
func ErlangFolder(app string) string {
	for range 4 { // ssl.app, ebin, ssl-11.8.1, lib
		app = app[:max(strings.LastIndexAny(app, `/\`), 0)]
	}
	return app
}

// cryptoHasMLKEM looks for ML-KEM in the crypto library beside an Erlang's TLS.
// known is false if there is none that can be read, or if there are several that
// differ, as which of them is used is not known. It could be in another layer of
// a container image, for one.
func cryptoHasMLKEM(library string) (there, known bool) {
	folders, err := regularfile.ReadDir(library)
	if err != nil {
		return false, false
	}
	for _, folder := range folders {
		if folder.Name() != "crypto" && !strings.HasPrefix(folder.Name(), "crypto-") {
			continue
		}
		for _, name := range []string{"crypto.so", "crypto.dll"} {
			// Never outside the folder, wherever a link in a container leads.
			contents, err := regularfile.ReadWithin(library, filepath.Join(folder.Name(), "priv", "lib", name), regularfile.MaxProgram)
			if err != nil {
				continue
			}
			has := CryptoHasMLKEM(contents)
			if known && has != there {
				return false, false
			}
			there, known = has, true
		}
	}
	return there, known
}

// CryptoHasMLKEM says the same of the contents of one crypto library.
func CryptoHasMLKEM(contents []byte) bool { return bytes.Contains(contents, erlangMLKEM) }
