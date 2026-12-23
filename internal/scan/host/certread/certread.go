// Package certread reads certificates from what a machine keeps them in:
// PEM and DER files, Java keystores, PKCS #12 files and the properties of a
// Windows certificate store. It reads facts only. The trust stores and the
// machine's own certificates are both read with it.
package certread

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

// ParseCertificates reads every certificate in a file's contents: PEM
// (certificates and OpenSSL's "trusted" certificates) or one in DER. bad counts the PEM certificate blocks that could not be
// read. Red Hat's "TRUSTED CERTIFICATE" blocks are a certificate followed
// by trust settings; the certificate is read and the settings ignored.
func ParseCertificates(data []byte) (certificates []*x509.Certificate, bad int) {
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if certificate, err := ParseOne(data); err == nil {
			return []*x509.Certificate{certificate}, 0
		}
		return nil, 0 // not a certificate file at all
	}
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return certificates, bad
		}
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		certificate, err := ParseOne(block.Bytes)
		if err != nil {
			bad++
			continue
		}
		certificates = append(certificates, certificate)
	}
}

// ParseOne reads one DER certificate, ignoring anything after it (the
// trust settings of a "TRUSTED CERTIFICATE").
func ParseOne(der []byte) (*x509.Certificate, error) {
	var first asn1.RawValue
	if _, err := asn1.Unmarshal(der, &first); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(first.FullBytes)
}

// LooksLikeCertificate says whether DER data starts as an X.509 certificate
// does: a SEQUENCE holding a SEQUENCE that starts with the version, marked [0].
// It tells a damaged certificate from the other things kept in files named
// .der or .cer (requests, public keys, PKCS #7), which hold something else
// there. Certificates of version 1, long out of use, have no version field
// and are not recognised.
func LooksLikeCertificate(der []byte) bool {
	for range 2 {
		if len(der) < 2 || der[0] != 0x30 {
			return false
		}
		header := 2 // the tag and a length of one byte
		if der[1] >= 0x80 {
			header += int(der[1] & 0x7f) // or the number of length bytes after it
		}
		if len(der) < header {
			return false
		}
		der = der[header:]
	}
	return len(der) > 0 && der[0] == 0xa0
}

// Fingerprint is a certificate's SHA-256 fingerprint in lower-case hex,
// as the network scan gives it.
func Fingerprint(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// SHA1Thumbprint is a certificate's SHA-1 thumbprint in upper-case hex, as
// Windows names it.
func SHA1Thumbprint(certificate *x509.Certificate) string {
	sum := sha1.Sum(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// Children reads the elements inside a DER structure's contents, and
// fails if there are fewer than least.
func Children(contents []byte, least int) ([]asn1.RawValue, error) {
	list := []asn1.RawValue{}
	for len(contents) > 0 {
		var value asn1.RawValue
		rest, err := asn1.Unmarshal(contents, &value)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
		contents = rest
	}
	if len(list) < least {
		return nil, fmt.Errorf("expected at least %d elements, found %d", least, len(list))
	}
	return list, nil
}
