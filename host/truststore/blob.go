package truststore

import "crypto/x509"

// What other packages may use from the Windows store reader: the machine's
// own certificates (package certificates) live in the same kind of registry
// stores, with the same Blob values.

// BlobProperties splits a certificate's Blob value into its properties,
// by property ID. Property 32 is the certificate (DER), 2 the key
// provider information, 11 the friendly name.
func BlobProperties(blob []byte) map[int][]byte {
	return blobProperties(blob)
}

// BlobCertificate and the other property IDs used outside this package.
const (
	PropKeyProviderInfo = 2 // CERT_KEY_PROV_INFO_PROP_ID: where the private key is
	PropCertificate     = propCertificate
)

// FriendlyName reads the friendly name from a Blob's properties, or "".
func FriendlyName(properties map[int][]byte) string {
	return describeProperties(properties).FriendlyName
}

// Usages names the uses listed in a DER list of object identifiers.
func Usages(data []byte) []string {
	return usages(data)
}

// SHA1Thumbprint is a certificate's SHA-1 thumbprint, upper-case hex, as
// Windows names it.
var SHA1Thumbprint = sha1Hex

// ParseCertificates reads every certificate in a file's contents: PEM
// (certificates and OpenSSL's "trusted" certificates) or one in DER. bad
// counts those that could not be read.
func ParseCertificates(data []byte) (certificates []*x509.Certificate, bad int) {
	return parseCertificates(data)
}
