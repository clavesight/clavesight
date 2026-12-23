package certinfo

// This file says what kind of public key a certificate holds and what it was
// signed with, including the algorithms Go's own certificate reader does not
// know.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// PublicKeyReport describes a certificate's public key.
type PublicKeyReport struct {
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}

// DescribePublicKey says what kind of public key a certificate holds and
// how big it is.
func DescribePublicKey(certificate *x509.Certificate) PublicKeyReport {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(key.N.BitLen())}
	case *ecdsa.PublicKey:
		params := key.Curve.Params()
		return PublicKeyReport{Algorithm: "ECDSA", Bits: scalar.Bits(params.BitSize), Curve: params.Name}
	case ed25519.PublicKey:
		return PublicKeyReport{Algorithm: "Ed25519", Bits: 256}
	case *mldsa.PublicKey:
		// Post-quantum ML-DSA: the parameter set is the algorithm name
		// ("ML-DSA-65"), as in the TLS signature scheme names.
		return PublicKeyReport{Algorithm: key.Parameters().String()}
	}
	// An RSA key marked for RSA-PSS signatures only, which Go's
	// certificate reader leaves unread (some roots made since 2025 have
	// one). It is an RSA key like any other, so it is reported as one.
	if bits, ok := rsaPSSKeyBits(certificate.RawSubjectPublicKeyInfo); ok {
		return PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(bits)}
	}
	if certificate.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		// Go knows nothing about it: name the type by its number (OID)
		// rather than writing Go's "0". Post-quantum SLH-DSA, which Go
		// does not read, is named from its OID, and so is Ed448.
		if oid, ok := publicKeyOID(certificate.RawSubjectPublicKeyInfo); ok {
			if name, isSLHDSA := SLHDSAByOID[oid.String()]; isSLHDSA {
				return PublicKeyReport{Algorithm: name}
			}
			if oid.Equal(oidEd448) {
				return PublicKeyReport{Algorithm: "Ed448", Bits: 448}
			}
			return PublicKeyReport{Algorithm: "unknown key type " + oid.String()}
		}
		return PublicKeyReport{Algorithm: "unknown key type"}
	}
	// Anything else (for example DSA): report what Go calls it.
	return PublicKeyReport{Algorithm: certificate.PublicKeyAlgorithm.String()}
}

// SignatureAlgorithmName names the algorithm a certificate was signed with,
// as Go names it ("SHA256-RSA", "ECDSA-SHA384"). Go no longer recognises
// MD2 with RSA, which very old roots still in some trust stores use (such
// as VeriSign's 1996 Class 3 root in Java's list), and calls it, like any
// other algorithm it does not know, "0". So the algorithm's number (OID)
// is read from the certificate: MD2 with RSA becomes "MD2-RSA", which the
// policy knows, Ed448 and SLH-DSA get their names, and anything else "unknown signature algorithm" with its
// OID, never "0".
func SignatureAlgorithmName(certificate *x509.Certificate) string {
	if certificate.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return certificate.SignatureAlgorithm.String()
	}
	// A certificate is a sequence of three things: the signed part, the
	// signature algorithm, and the signature.
	var parts struct {
		Signed    asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(certificate.Raw, &parts); err != nil {
		return "unknown signature algorithm"
	}
	if parts.Algorithm.Algorithm.Equal(oidMD2WithRSA) {
		return "MD2-RSA"
	}
	if parts.Algorithm.Algorithm.Equal(oidEd448) {
		return "Ed448"
	}
	if name, isSLHDSA := SLHDSAByOID[parts.Algorithm.Algorithm.String()]; isSLHDSA {
		return name
	}
	return "unknown signature algorithm " + parts.Algorithm.Algorithm.String()
}

// SLHDSAByOID names the twelve SLH-DSA parameter sets (FIPS 205,
// post-quantum hash-based signatures) by their OIDs (RFC 9909), the same
// for a key and for a signature: "SLH-DSA-SHA2-128s" and so on, as
// OpenSSL names them. The number is the security level in bits; "s" is
// small signatures, "f" fast signing. Go cannot read these keys, so they
// are named from the OID.
var SLHDSAByOID = map[string]string{
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// oidEd448 is Ed448, for a key and a signature alike (RFC 8410).
var oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

// oidMD2WithRSA is md2WithRSAEncryption (RFC 3279).
var oidMD2WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 2}

// oidRSAPSS marks a public key as an RSA key for RSA-PSS signatures only
// (id-RSASSA-PSS, RFC 4055).
var oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// subjectPublicKeyInfo is the part of a certificate that holds its public
// key: the key type (an OID, with settings that are not needed here) and
// the key itself.
type subjectPublicKeyInfo struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

// publicKeyOID gives the key type of a certificate's public key.
func publicKeyOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	var info subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(raw, &info); err != nil || len(rest) > 0 {
		return nil, false
	}
	return info.Algorithm.Algorithm, true
}

// rsaPSSKeyBits gives the size of an RSA-PSS public key; ok is false if
// the key is of another type or cannot be read. The key is written as an
// ordinary RSA key would be: its modulus and its exponent.
func rsaPSSKeyBits(raw []byte) (bits int, ok bool) {
	var info subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(raw, &info); err != nil || len(rest) > 0 || !info.Algorithm.Algorithm.Equal(oidRSAPSS) {
		return 0, false
	}
	var key struct {
		Modulus  *big.Int
		Exponent int
	}
	if rest, err := asn1.Unmarshal(info.PublicKey.Bytes, &key); err != nil || len(rest) > 0 || key.Modulus == nil {
		return 0, false
	}
	return key.Modulus.BitLen(), true
}
