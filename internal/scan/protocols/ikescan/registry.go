package ikescan

import "github.com/clavesight/clavesight/internal/data/report/ikereport"

// This file is the "dictionary" of IKEv2 algorithms the scanner tests.
//
// IKEv2 negotiates four kinds of algorithm ("transform types"):
//
//	1 encryption      protects the IKE messages
//	2 PRF             derives keys ("pseudo-random function")
//	3 integrity       detects tampering (not needed with AEAD encryption,
//	                  which has it built in)
//	4 key exchange    agrees the shared secret: Diffie-Hellman groups
//
// plus, since RFC 9370, "additional key exchanges" (types 6 to 12), which is
// how post-quantum ML-KEM is added alongside a classic group.
//
// Every algorithm is identified by a number from the IANA registry:
// https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml
//
// Each entry also lists its building blocks ("primitives"), such as
// "AES-256" and "GCM". The security policy classifies those building
// blocks (see the policy package); nothing here decides what is or is not
// compliant.

// Transform types.
const (
	transformEncryption  = 1
	transformPRF         = 2
	transformIntegrity   = 3
	transformKeyExchange = 4
	transformAdditional1 = 6 // first "additional key exchange" (RFC 9370)
)

// keyExchangeSize returns the public value size for a group, or 0 if the
// group is not one we know.
func keyExchangeSize(group uint16) int {
	a, found := ikereport.FindAlgorithm(ikereport.KeyExchangeGroups, group, 0)
	if !found {
		return 0
	}
	return a.KeyExchangeBytes
}

// transformsOf turns a list of algorithms into transforms of one type.
func transformsOf(transformType byte, list []ikereport.Algorithm) []transform {
	result := []transform{}
	for _, a := range list {
		result = append(result, transform{Type: transformType, ID: a.ID, KeyBits: a.KeyBits})
	}
	return result
}

// aeadOnly and nonAEADOnly split the encryption algorithms into the two
// kinds, which must go in separate proposals.
func aeadOnly(list []ikereport.Algorithm) []ikereport.Algorithm {
	result := []ikereport.Algorithm{}
	for _, a := range list {
		if a.AEAD {
			result = append(result, a)
		}
	}
	return result
}

func nonAEADOnly(list []ikereport.Algorithm) []ikereport.Algorithm {
	result := []ikereport.Algorithm{}
	for _, a := range list {
		if !a.AEAD {
			result = append(result, a)
		}
	}
	return result
}
