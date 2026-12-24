package libraries

// Botan and Mbed TLS hold cryptography and TLS, and programs often need them
// for the cryptography alone: KeePassXC encrypts its database with Botan.
// Counting such a copy as a TLS library gives an answer nobody can act on, as
// no connection uses it.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// tlsUnused says whether the programs found that need a library use only its
// cryptography. It answers false wherever that is not shown, so that a
// library is left out of the TLS answer only on evidence. Call it after the
// linking is worked out, and only when the whole disk was searched: the
// program that uses the TLS could be in a folder left out.
func (s *search) tlsUnused(library softwarereport.Library) bool {
	if len(library.LinkedBy) == 0 {
		return false
	}
	switch library.Name {
	case "Botan": // one file holds both, so look at what the programs take
		imports, known := s.links.UsersImport(library.Path, isBotanTLS)
		return known && !imports
	case "Mbed TLS": // TLS is a second file, libmbedtls
		return !s.links.Needed(isMbedTLS)
	}
	return false
}

// isBotanTLS says whether a symbol belongs to Botan's TLS: a C++ name in the
// namespace Botan::TLS. (Botan's C interface has no TLS.)
func isBotanTLS(symbol string) bool {
	return strings.Contains(symbol, "5Botan3TLS")
}

// isMbedTLS says whether a library name is Mbed TLS's TLS library.
func isMbedTLS(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "libmbedtls.") || lower == "mbedtls.dll"
}
