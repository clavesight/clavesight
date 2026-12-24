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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"sort"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"time"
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
// short description of where it came from, for the report. If one cannot be
// read, those before it are still added: the first is the server's own.
func (c *certificateCollection) addRaw(rawChain [][]byte, when string) error {
	chain := []*x509.Certificate{}
	for _, raw := range rawChain {
		certificate, err := x509.ParseCertificate(raw)
		if err != nil {
			c.add(chain, when)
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
func (c *certificateCollection) reports(hostName string) []tlsreport.CertificateReport {
	reports := []tlsreport.CertificateReport{}
	for _, fingerprint := range c.order {
		chain := c.chains[fingerprint]
		leaf := chain[0]

		report := tlsreport.CertificateReport{
			Subject:            certinfo.DistinguishedName(leaf.Subject),
			Issuer:             certinfo.DistinguishedName(leaf.Issuer),
			SerialNumber:       leaf.SerialNumber.Text(16),
			DNSNames:           leaf.DNSNames,
			NotBefore:          leaf.NotBefore,
			NotAfter:           leaf.NotAfter,
			PublicKey:          certinfo.DescribePublicKey(leaf),
			SignatureAlgorithm: certinfo.SignatureAlgorithmName(leaf),
			SHA256Fingerprint:  fingerprint,
			SeenDuring:         c.seenDuring[fingerprint],
			Chain:              []tlsreport.ChainCertReport{},
			Details:            certinfo.DescribeDetails(leaf),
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
			report.Chain = append(report.Chain, tlsreport.ChainCertReport{
				Subject:            certinfo.DistinguishedName(certificate.Subject),
				Issuer:             certinfo.DistinguishedName(certificate.Issuer),
				SerialNumber:       certificate.SerialNumber.Text(16),
				NotBefore:          certificate.NotBefore,
				NotAfter:           certificate.NotAfter,
				PublicKey:          certinfo.DescribePublicKey(certificate),
				SignatureAlgorithm: certinfo.SignatureAlgorithmName(certificate),
				IssuerKey:          found.key,
				IssuerFingerprint:  found.fingerprint,
				IssuerMatch:        found.match,
				SubjectKeyID:       keyID(certificate.SubjectKeyId),
				AuthorityKeyID:     keyID(certificate.AuthorityKeyId),
				SHA256Fingerprint:  sha256Fingerprint(certificate),
				FromTrustStore:     rootFromStore && certificate == root,
				Details:            certinfo.DescribeDetails(certificate),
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
			return newIssuer(candidate, tlsreport.IssuerMatchSignature)
		}
	}
	for _, candidate := range candidates {
		if !candidate.Equal(certificate) &&
			bytes.Equal(certificate.RawIssuer, candidate.RawSubject) &&
			len(certificate.AuthorityKeyId) > 0 &&
			bytes.Equal(certificate.AuthorityKeyId, candidate.SubjectKeyId) {
			return newIssuer(candidate, tlsreport.IssuerMatchName)
		}
	}
	return issuer{}
}

// issuer is the certificate that signed another, as findIssuer found it;
// all empty if not found.
type issuer struct {
	key         *certinfo.PublicKeyReport
	fingerprint string
	match       string
}

func newIssuer(certificate *x509.Certificate, match string) issuer {
	key := certinfo.DescribePublicKey(certificate)
	return issuer{key: &key, fingerprint: sha256Fingerprint(certificate), match: match}
}

// keyID writes a key identifier in hex ("" if there is none).
func keyID(id []byte) string {
	return hex.EncodeToString(id)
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
		CurvePreferences:   everyGoGroup,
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

// standardTLSTwice makes the connection again, after a wait, if the server
// hung up on it: it may be turning us away (see turnedaway.go).
func (s *Scanner) standardTLSTwice() (tls.ConnectionState, error) {
	state, err := s.fetchCertificatesWithStandardTLS()
	if err != nil && HungUp(err) && s.answered && s.blocked == nil {
		time.Sleep(turnedAwayWaits[0])
		if again, errAgain := s.fetchCertificatesWithStandardTLS(); errAgain == nil {
			s.turnedAway = true
			return again, nil
		}
	}
	return state, err
}
