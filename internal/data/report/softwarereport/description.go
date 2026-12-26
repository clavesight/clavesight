package softwarereport

// What a library's description and path tell beyond the words. The scan writes the
// descriptions, and the readiness answers go by some of them, so changing one changes
// the answers for results saved before.

import "strings"

// Descriptions of a library that is part of something else, or has no TLS
// (Library.Description).
const (
	InsideNode         = "built into Node.js"
	InsideCryptography = "built into Python's cryptography package"
	InsideProgram      = "built into this program"
	InsideNoTLS        = "built into this program, without TLS"
	WithoutLibssl      = "without TLS: no libssl.dll beside it"
	InsideChromium     = "built into Chromium"
	InsideSSHClient    = "SSH client with its own cryptography"
	InsideSSHServer    = "SSH server with its own cryptography"

	// InsideRust and InsideElectron begin a description: ", with ring 0.17.14" and
	// " 45.6.1" (Electron's version) follow.
	InsideRust     = "built into a Rust program"
	InsideElectron = "built into Electron"
)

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
