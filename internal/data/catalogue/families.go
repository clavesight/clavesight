package catalogue

// This file is what the post-quantum algorithms are called together, and
// which of them a piece of software rests on. A policy file uses it to say
// which algorithms it does not trust ("lattice", "ML-KEM", "ML-KEM-768"; see
// judgement.Trust).

import (
	"slices"
	"strings"
)

// The families: algorithms whose safety rests on the same kind of
// mathematics, so that one discovery can weaken them all.
const (
	Lattice   = "lattice"
	HashBased = "hash-based"
)

// family is one family and its algorithms.
type family struct {
	name       string
	algorithms []string
}

// families lists the families. The drafts of ML-KEM are lattice-based too:
// they do not count as ready anyway, but a policy still judges them.
var families = []family{
	{Lattice, append([]string{MLKEM, MLDSA, SNTRUP761}, drafts...)},
	{HashBased, []string{SLHDSA}},
}

// FamilyMembers gives the algorithms of a family as people should read them
// (without the drafts), nil if the name is not a family's.
func FamilyMembers(name string) []string {
	for _, f := range families {
		if f.name == name {
			return slices.DeleteFunc(slices.Clone(f.algorithms), func(algorithm string) bool { return slices.Contains(drafts, algorithm) })
		}
	}
	return nil
}

// Families lists the names of the families.
func Families() []string {
	names := []string{}
	for _, f := range families {
		names = append(names, f.name)
	}
	return names
}

// Algorithms lists the post-quantum algorithms, whatever their size.
func Algorithms() []string { return []string{MLKEM, SNTRUP761, MLDSA, SLHDSA} }

// GroupNames lists the names that mean several primitives at once: the
// families and the algorithms.
func GroupNames() []string { return append(Families(), Algorithms()...) }

// Covers says whether a name (a family, an algorithm or one size of it)
// means this primitive: "lattice" and "ML-KEM" both cover "ML-KEM-768".
func Covers(name, primitive string) bool {
	if name == primitive || strings.HasPrefix(primitive, name+"-") {
		return true
	}
	for _, f := range families {
		if f.name == name {
			return slices.ContainsFunc(f.algorithms, func(algorithm string) bool { return Covers(algorithm, primitive) })
		}
	}
	return false
}

// Breadth says how much a name covers: 0 for one primitive, 1 for an
// algorithm of several sizes, 2 for a family.
func Breadth(name string) int {
	switch {
	case FamilyMembers(name) != nil:
		return 2
	case slices.Contains(GroupNames(), name):
		return 1
	}
	return 0
}

// IsPostQuantum says whether a primitive is a post-quantum algorithm of any
// kind: a key exchange, a draft of one, or a signature.
func IsPostQuantum(primitive string) bool {
	return IsKEMOrDraft(primitive) || IsSignature(primitive)
}

// KEMsOf lists the primitives of the post-quantum key exchanges that a name
// covers: every size of ML-KEM.
func KEMsOf(name string) []string {
	return slices.DeleteFunc(slices.Clone(kems), func(primitive string) bool { return !Covers(name, primitive) })
}

// What software offers without a setting that says otherwise. The other
// sizes of ML-KEM are often there too, but only for a program that asks.
var (
	// TLSDefault is what TLS libraries offer: the post-quantum half of
	// HybridGroup.
	TLSDefault = []string{"ML-KEM-768"}
	// SSHDefault is what SSH programs offer: mlkem768x25519-sha256 and
	// sntrup761x25519-sha512.
	SSHDefault = []string{"ML-KEM-768", SNTRUP761}
)

// SSHKeyExchangesOf gives the primitives of the key exchanges that an SSH
// program's capabilities (MLKEM, SNTRUP761) stand for. SSH has one size of
// ML-KEM.
func SSHKeyExchangesOf(capabilities []string) []string {
	return slices.DeleteFunc(slices.Clone(SSHDefault), func(primitive string) bool {
		return !slices.ContainsFunc(capabilities, func(capability string) bool { return Covers(capability, primitive) })
	})
}

// restsOn says which post-quantum key exchange makes each of the software
// primitives (AllPrimitives) a good one: an "OpenSSL-3.5-or-later" is good
// because it offers ML-KEM. A test checks that every one the built-in policy
// passes is here.
var restsOn = map[string][]string{
	"OpenSSL-3.5-or-later":                     TLSDefault,
	"GnuTLS-with-ML-KEM":                       TLSDefault,
	"rustls-with-ML-KEM":                       TLSDefault,
	erlangWith:                                 TLSDefault,
	erlangLater:                                TLSDefault,
	"MbedTLS-with-post-quantum":                TLSDefault,
	"Botan-with-ML-KEM":                        TLSDefault,
	"wolfSSL-with-ML-KEM":                      TLSDefault,
	"BoringSSL-with-ML-KEM":                    TLSDefault,
	"AWS-LC-with-ML-KEM":                       TLSDefault,
	"NSS-3.105-or-later":                       TLSDefault,
	"LibreSSL-4.3-or-later":                    TLSDefault,
	"Java-27-or-later":                         TLSDefault,
	"Go-TLS-ML-KEM":                            TLSDefault,
	"Bouncy-Castle-TLS-with-ML-KEM":            TLSDefault,
	"Bouncy-Castle-TLS-ML-KEM-after-classical": TLSDefault,

	// The libraries of cryptography in general have every size.
	"Libgcrypt-1.11-or-later":   kems,
	"Bouncy-Castle-with-ML-KEM": kems,

	"libssh-0.12-or-later":    SSHDefault,
	"SSH-client-post-quantum": SSHDefault,
	"SSH-server-post-quantum": SSHDefault,
}

// RestsOn gives the post-quantum algorithms that a primitive depends on:
// itself for an algorithm, those of its default key exchange for a piece of
// software, and none for anything that is not post-quantum.
func RestsOn(primitive string) []string {
	if IsPostQuantum(primitive) {
		return []string{primitive}
	}
	return restsOn[primitive]
}
