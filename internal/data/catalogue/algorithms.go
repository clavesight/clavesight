// Package catalogue is where the program keeps what it knows about
// post-quantum cryptography: which algorithms are post-quantum
// (algorithms.go), and what each product can do, by its version and by what
// its files hold (libraries.go, java.go, golang.go, openssh.go).
//
// The answers are needed by the policy, the reports, the CBOM and the host
// scan. They are kept here, and only here, so that they cannot disagree, and
// so that a new algorithm or a new release of a library is a line in a table.
// A record of a scan holds what was seen (a version, a name found in a file)
// and never these answers, so that a better table reaches old records too.
//
// These are facts, not judgements: whether to recommend something is the
// policy's business. The package depends on nothing but the version
// comparison.
//
// When a new key exchange is standardised (HQC is expected next), add it to
// kems and kemNames below, and to the protocols' own tables of numbers and
// names (tlsreport, sshreport and ikereport). It will also need its levels in
// the cbom package (describe.go, levels.go).
package catalogue

import (
	"slices"
	"strings"
)

// The names that software's capabilities and the evidence for them use for
// the post-quantum algorithms, whatever their size.
const (
	MLKEM     = "ML-KEM"
	MLDSA     = "ML-DSA"
	SLHDSA    = "SLH-DSA"
	SNTRUP761 = "sntrup761"
)

// HybridGroup is the TLS key exchange group that every library which has
// ML-KEM in TLS offers.
const HybridGroup = "X25519MLKEM768"

// kems are the standardised or established post-quantum key exchanges (each
// is a "key encapsulation mechanism", KEM), by their primitive names.
var kems = []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "sntrup761"}

// kemNames are how those key exchanges are written inside the names that
// protocols and settings use ("X25519MLKEM768", "GROUP-X25519-MLKEM768",
// "mlkem768x25519-sha256"), in small letters without "-" and "_".
var kemNames = []string{"mlkem", "sntrup761"}

// drafts are versions from before ML-KEM was standardised. They are still
// post-quantum in design, but current software has dropped them.
var drafts = []string{"Kyber-draft", "Pre-standard-ML-KEM"}

// signatures are how the names of the post-quantum signature primitives
// start; the rest is the size.
var signatures = []string{MLDSA, SLHDSA}

// IsKEM says whether a primitive is a post-quantum key exchange that counts
// towards being ready: the drafts do not.
func IsKEM(primitive string) bool {
	return slices.Contains(kems, primitive)
}

// HasKEM says whether any of an algorithm's primitives is a post-quantum key
// exchange (see IsKEM). A hybrid such as X25519MLKEM768 has one.
func HasKEM(primitives []string) bool {
	return slices.ContainsFunc(primitives, IsKEM)
}

// IsKEMOrDraft is IsKEM, but counts the drafts too. It is for describing
// what was found (the CBOM), not for judging it.
func IsKEMOrDraft(primitive string) bool {
	return IsKEM(primitive) || slices.Contains(drafts, primitive)
}

// NamesKEM says whether a name, as a protocol or a setting writes it, is that
// of a post-quantum key exchange, alone or in a hybrid. It is for settings,
// which may hold names that no table lists.
func NamesKEM(name string) bool {
	plain := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	return slices.ContainsFunc(kemNames, func(kem string) bool { return strings.Contains(plain, kem) })
}

// IsSignature says whether a primitive is a post-quantum signature.
func IsSignature(primitive string) bool {
	return slices.ContainsFunc(signatures, func(name string) bool { return strings.HasPrefix(primitive, name) })
}

// HasSignature says whether any of an algorithm's primitives is a
// post-quantum signature.
func HasSignature(primitives []string) bool {
	return slices.ContainsFunc(primitives, IsSignature)
}
