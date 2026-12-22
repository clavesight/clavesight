package catalogue

import "github.com/clavesight/clavesight/internal/util/vercmp"

// A Mac brings two sets of TLS code of its own, and both are inside the
// system's shared cache, not files that a disk search could find. What each
// can do goes by the version of macOS.
const (
	// AppleTLS is what Safari and most Mac apps use.
	AppleTLS = "Apple TLS (URLSession, Network framework)"
	// AppleLibreSSL is the LibreSSL that macOS's own curl and openssl use.
	AppleLibreSSL = "macOS LibreSSL (curl, openssl)"
)

// appleTLSSince is the macOS that offers X25519MLKEM768 to every server by
// itself (support.apple.com/en-us/122756, and seen from nscurl on 26.7.3).
const appleTLSSince = 26

// appleLibreSSLChecked is the newest macOS whose LibreSSL was looked at: it
// was 3.3.6 in 26.7.3, whose curl offered no ML-KEM. LibreSSL needs 4.3. An
// older macOS has the same or an older one; a newer one may have moved on.
const appleLibreSSLChecked = 26

// AppleTLSHasMLKEM says whether the TLS of Mac apps offers ML-KEM in a version
// of macOS. known is false if the version cannot be read.
func AppleTLSHasMLKEM(macOS string) (has, known bool) {
	return vercmp.AtLeast(macOS, appleTLSSince), vercmp.Readable(macOS)
}

// AppleLibreSSLHasNoMLKEM says whether macOS's own LibreSSL is known to be too
// old for ML-KEM. False means that it is not known, not that it has it.
func AppleLibreSSLHasNoMLKEM(macOS string) bool {
	return vercmp.Before(macOS, appleLibreSSLChecked+1)
}
