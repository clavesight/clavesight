package certread

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// ErrNotPKCS7 means the data is no PKCS #7 list of certificates.
var ErrNotPKCS7 = errors.New("not a PKCS #7 file")

// oidSignedData marks PKCS #7 "signed data". A .p7b file is a message of this
// kind with nothing signed in it, only the certificates that would go with it.
var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// ReadPKCS7 reads the certificates of a PKCS #7 message (RFC 2315, and CMS,
// RFC 5652) in DER or BER, such as a .p7b file that an authority sends with a new
// certificate and those above it. bad counts the certificates in it that could
// not be read. Signatures in it are not checked: only the list is read.
//
//	ContentInfo { signedData, [0] { version, digests, content, [0] certificates, ... } }
func ReadPKCS7(der []byte) (certificates []*x509.Certificate, bad int, err error) {
	der = toDER(der)
	var message struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"tag:0,explicit,optional"`
	}
	if _, err := asn1.Unmarshal(der, &message); err != nil || !message.Type.Equal(oidSignedData) {
		return nil, 0, ErrNotPKCS7
	}
	var signed asn1.RawValue
	if _, err := asn1.Unmarshal(message.Content.Bytes, &signed); err != nil {
		return nil, 0, err
	}
	parts, err := Children(signed.Bytes, 3)
	if err != nil {
		return nil, 0, err
	}
	for _, part := range parts[3:] {
		if part.Class != asn1.ClassContextSpecific || part.Tag != 0 {
			continue // [1] is lists of revoked certificates; then the signers
		}
		list, err := Children(part.Bytes, 0)
		if err != nil {
			return nil, 0, err
		}
		for _, one := range list {
			if one.Class != asn1.ClassUniversal || one.Tag != asn1.TagSequence {
				continue // another kind (an attribute certificate)
			}
			certificate, err := x509.ParseCertificate(one.FullBytes)
			if err != nil {
				bad++
				continue
			}
			certificates = append(certificates, certificate)
		}
	}
	return certificates, bad, nil
}

// isBCFKS says whether DER data is a Bouncy Castle FIPS keystore. All of it is
// encrypted with the store's password, names and certificates too:
//
//	ObjectStore { EncryptedObjectStoreData { { PBES2, ... }, encrypted }, integrity check }
func isBCFKS(der []byte) bool {
	var store struct {
		Data struct {
			Algorithm struct {
				Type       asn1.ObjectIdentifier
				Parameters asn1.RawValue
			}
			Encrypted []byte
		}
		Check asn1.RawValue
	}
	_, err := asn1.Unmarshal(der, &store)
	return err == nil && store.Data.Algorithm.Type.Equal(oidPBES2)
}
