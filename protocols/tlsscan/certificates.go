package tlsscan

// This file handles the server's certificates.
//
// A server can hold more than one certificate. A common setup has one with
// an RSA key and one with an ECDSA key, and gives each client whichever it
// can use. So we collect every certificate chain we see during the scan,
// set aside duplicates, and report each distinct one once.
//
// Certificates come from two places:
//
//  1. Our hand-made TLS 1.2 (and older) probes, where the certificate is
//     sent unencrypted and we can read it directly.
//  2. One ordinary connection made with Go's crypto/tls package. This
//     covers servers that only speak TLS 1.3, where the certificate is
//     encrypted and only a full TLS implementation can read it.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"sort"
)

// certificateCollection remembers each distinct certificate chain we see.
type certificateCollection struct {
	// order keeps leaf fingerprints in the order first seen, so the
	// report is stable from one run to the next.
	order []string

	// chains maps a leaf certificate's fingerprint to its chain.
	chains map[string][]*x509.Certificate

	// seenDuring maps a fingerprint to a description of when we saw it.
	seenDuring map[string][]string
}

func newCertificateCollection() *certificateCollection {
	return &certificateCollection{
		chains:     map[string][]*x509.Certificate{},
		seenDuring: map[string][]string{},
	}
}

// addRaw adds a chain of raw (DER) certificates, leaf first. "when" is a
// short description of where it came from, for the report.
func (c *certificateCollection) addRaw(rawChain [][]byte, when string) error {
	chain := []*x509.Certificate{}
	for _, raw := range rawChain {
		certificate, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		chain = append(chain, certificate)
	}
	c.add(chain, when)
	return nil
}

// add adds a chain of parsed certificates, leaf first.
func (c *certificateCollection) add(chain []*x509.Certificate, when string) {
	if len(chain) == 0 {
		return
	}
	fingerprint := sha256Fingerprint(chain[0])

	if _, known := c.chains[fingerprint]; !known {
		c.order = append(c.order, fingerprint)
		c.chains[fingerprint] = chain
	}
	for _, previous := range c.seenDuring[fingerprint] {
		if previous == when {
			return // already noted
		}
	}
	c.seenDuring[fingerprint] = append(c.seenDuring[fingerprint], when)
}

// reports describes every collected certificate for the final report.
// hostName is used to check that the certificate matches the host; pass
// an empty string to skip that check.
func (c *certificateCollection) reports(hostName string) []CertificateReport {
	reports := []CertificateReport{}
	for _, fingerprint := range c.order {
		chain := c.chains[fingerprint]
		leaf := chain[0]

		report := CertificateReport{
			Subject:            DistinguishedName(leaf.Subject),
			Issuer:             DistinguishedName(leaf.Issuer),
			SerialNumber:       leaf.SerialNumber.Text(16),
			DNSNames:           leaf.DNSNames,
			NotBefore:          leaf.NotBefore,
			NotAfter:           leaf.NotAfter,
			PublicKey:          DescribePublicKey(leaf),
			SignatureAlgorithm: SignatureAlgorithmName(leaf),
			SHA256Fingerprint:  fingerprint,
			SeenDuring:         c.seenDuring[fingerprint],
			Chain:              []ChainCertReport{},
			Details:            DescribeDetails(leaf),
		}
		if report.DNSNames == nil {
			report.DNSNames = []string{}
		}
		sort.Strings(report.SeenDuring)

		// Would a normal client trust this certificate? Checking finds the
		// root certificate too, which is added to the chain if the server
		// did not send it.
		root, err := verifyChain(chain, hostName)
		if err != nil {
			report.VerificationError = err.Error()
		} else {
			report.TrustedBySystem = true
		}
		known := chain[1:]
		rootFromStore := root != nil && !containsCertificate(chain, root)
		if rootFromStore {
			known = append(append([]*x509.Certificate{}, known...), root)
		}

		found := findIssuer(leaf, known)
		report.IssuerKey, report.IssuerFingerprint, report.IssuerMatch = found.key, found.fingerprint, found.match
		report.SubjectKeyID, report.AuthorityKeyID = keyID(leaf.SubjectKeyId), keyID(leaf.AuthorityKeyId)
		for _, certificate := range known {
			found := findIssuer(certificate, known)
			report.Chain = append(report.Chain, ChainCertReport{
				Subject:            DistinguishedName(certificate.Subject),
				Issuer:             DistinguishedName(certificate.Issuer),
				SerialNumber:       certificate.SerialNumber.Text(16),
				NotBefore:          certificate.NotBefore,
				NotAfter:           certificate.NotAfter,
				PublicKey:          DescribePublicKey(certificate),
				SignatureAlgorithm: SignatureAlgorithmName(certificate),
				IssuerKey:          found.key,
				IssuerFingerprint:  found.fingerprint,
				IssuerMatch:        found.match,
				SubjectKeyID:       keyID(certificate.SubjectKeyId),
				AuthorityKeyID:     keyID(certificate.AuthorityKeyId),
				SHA256Fingerprint:  sha256Fingerprint(certificate),
				FromTrustStore:     rootFromStore && certificate == root,
				Details:            DescribeDetails(certificate),
			})
		}

		reports = append(reports, report)
	}
	return reports
}

// trustStore holds the root certificates chains are checked against: nil
// means the system's own, which is what the program always uses. Tests
// set their own.
var trustStore *x509.CertPool

// verifyChain checks a chain the way a web browser would: does it lead to a
// root certificate this computer trusts, is it in date, and (if hostName is
// given) is it issued for this host name? It returns the root certificate
// the chain leads to, if the chain itself is good, even when the host name
// does not match.
func verifyChain(chain []*x509.Certificate, hostName string) (root *x509.Certificate, err error) {
	intermediates := x509.NewCertPool()
	for _, certificate := range chain[1:] {
		intermediates.AddCert(certificate)
	}

	// The host name is checked separately, so that a certificate for
	// another name still gives its root.
	chains, err := chain[0].Verify(x509.VerifyOptions{Intermediates: intermediates, Roots: trustStore})
	if err != nil {
		return nil, err
	}
	// There may be several ways to a trusted root (through cross-signed
	// certificates, for example); the first is the one Go prefers.
	verified := chains[0]
	root = verified[len(verified)-1]

	if hostName != "" {
		if err := chain[0].VerifyHostname(hostName); err != nil {
			return root, err
		}
	}
	return root, nil
}

// containsCertificate says whether a list holds this exact certificate.
func containsCertificate(list []*x509.Certificate, wanted *x509.Certificate) bool {
	for _, certificate := range list {
		if certificate.Equal(wanted) {
			return true
		}
	}
	return false
}

// isSelfSigned says whether a certificate names itself as its issuer, as
// root certificates do. Its signature on itself proves nothing: it is
// trusted because it is in the trust store, not because of the signature.
func isSelfSigned(certificate *x509.Certificate) bool {
	return bytes.Equal(certificate.RawSubject, certificate.RawIssuer)
}

// findIssuer finds which of the candidate certificates signed this one, and
// describes its key; nil if none did or the certificate is self-signed.
// The signature is checked, which proves it. Go refuses to check SHA-1
// signatures, so for those the issuer is matched as path-building software
// does: the issuer's name and key identifier must match the certificate's
// issuer name and authority key identifier.
func findIssuer(certificate *x509.Certificate, candidates []*x509.Certificate) issuer {
	if isSelfSigned(certificate) {
		return issuer{}
	}
	for _, candidate := range candidates {
		if candidate.Equal(certificate) {
			continue
		}
		if certificate.CheckSignatureFrom(candidate) == nil {
			return newIssuer(candidate, IssuerMatchSignature)
		}
	}
	for _, candidate := range candidates {
		if !candidate.Equal(certificate) &&
			bytes.Equal(certificate.RawIssuer, candidate.RawSubject) &&
			len(certificate.AuthorityKeyId) > 0 &&
			bytes.Equal(certificate.AuthorityKeyId, candidate.SubjectKeyId) {
			return newIssuer(candidate, IssuerMatchName)
		}
	}
	return issuer{}
}

// How a certificate's issuer was found (CertificateReport.IssuerMatch).
const (
	IssuerMatchSignature = "signature checked"
	IssuerMatchName      = "issuer name and key identifier (signature not checked)"
)

// issuer is the certificate that signed another, as findIssuer found it;
// all empty if not found.
type issuer struct {
	key         *PublicKeyReport
	fingerprint string
	match       string
}

func newIssuer(certificate *x509.Certificate, match string) issuer {
	key := DescribePublicKey(certificate)
	return issuer{key: &key, fingerprint: sha256Fingerprint(certificate), match: match}
}

// keyID writes a key identifier in hex ("" if there is none).
func keyID(id []byte) string {
	return hex.EncodeToString(id)
}

// DescribePublicKey says what kind of public key a certificate holds and
// how big it is.
func DescribePublicKey(certificate *x509.Certificate) PublicKeyReport {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return PublicKeyReport{Algorithm: "RSA", Bits: key.N.BitLen()}
	case *ecdsa.PublicKey:
		params := key.Curve.Params()
		return PublicKeyReport{Algorithm: "ECDSA", Bits: params.BitSize, Curve: params.Name}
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
		return PublicKeyReport{Algorithm: "RSA", Bits: bits}
	}
	if certificate.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		// Go knows nothing about it: name the type by its number (OID)
		// rather than writing Go's "0". Post-quantum SLH-DSA, which Go
		// does not read, is named from its OID.
		if oid, ok := publicKeyOID(certificate.RawSubjectPublicKeyInfo); ok {
			if name, isSLHDSA := SLHDSAByOID[oid.String()]; isSLHDSA {
				return PublicKeyReport{Algorithm: name}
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
// policy knows, and anything else "unknown signature algorithm" with its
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

// sha256Fingerprint returns a certificate's SHA-256 fingerprint in hex,
// a common way of identifying a certificate exactly.
func sha256Fingerprint(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// fetchCertificatesWithStandardTLS makes one normal TLS connection with Go's
// crypto/tls and returns what it agreed (the certificate chain is
// PeerCertificates, the version Version, and a stapled OCSP response, which
// Go's client always asks for, OCSPResponse).
//
// We turn off certificate checking for this connection, so that we can
// still report on servers with broken or self-signed certificates. The
// chain is checked separately afterwards (see verifyChain).
func (s *Scanner) fetchCertificatesWithStandardTLS() (tls.ConnectionState, error) {
	config := &tls.Config{
		ServerName:         s.ServerName,
		InsecureSkipVerify: true, // see the comment above
		MinVersion:         tls.VersionTLS10,
		NextProtos:         s.alpn,
		CipherSuites:       EveryGoCipherSuite(), // see oldservers.go
	}

	conn, err := s.connect()
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, config)
	if err := tlsConn.Handshake(); err != nil {
		return tls.ConnectionState{}, err
	}
	return tlsConn.ConnectionState(), nil
}
