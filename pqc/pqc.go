// Package pqc answers one question for the whole program: which building
// blocks ("primitives") are post-quantum key exchange?
//
// The answer is needed by the policy, the reports, the CBOM and the host
// scan. It is kept here, and only here, so that they cannot disagree: when a
// new one is standardised (HQC is expected next), add it to the list below.
// It will also need its levels in the cbom package (describe.go, levels.go).
//
// This is a fact about the algorithms, not a judgment: whether to recommend
// one is the policy's business.
package pqc

import "slices"

// kems are the standardised or established post-quantum key exchanges (each
// is a "key encapsulation mechanism", KEM), by their primitive names.
var kems = []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "sntrup761"}

// drafts are versions from before ML-KEM was standardised. They are still
// post-quantum in design, but current software has dropped them.
var drafts = []string{"Kyber-draft", "Pre-standard-ML-KEM"}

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
