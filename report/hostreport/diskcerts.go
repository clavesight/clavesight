package hostreport

import (
	"time"

	"github.com/clavesight/clavesight/certinfo"
)

// CertificateFile is one certificate found in a file, or a file whose
// certificates could not be read (NotRead says why).
type CertificateFile struct {
	// Path is the file, or for a Windows store its registry key.
	Path  string `json:"path"`
	Owner string `json:"owner"` // "machine", or "user NAME" for a home folder

	// Format is "PEM", "DER", "PKCS #12", "JKS", "JCEKS", or "Windows
	// certificate store" (storecerts.go). Store is then the store's name
	// as Windows gives it, and FriendlyName the certificate's.
	Format       string `json:"format"`
	Store        string `json:"store,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
	NotRead      string `json:"not_read,omitempty"`

	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before,omitzero"`
	NotAfter          time.Time `json:"not_after,omitzero"`
	Expired           bool      `json:"expired,omitempty"`
	SelfSigned        bool      `json:"self_signed,omitempty"`
	CA                bool      `json:"ca,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
	SerialNumber      string    `json:"serial_number,omitempty"`

	// PublicKey and the signature are classified as for the machine's
	// certificates; a self-signed certificate's signature is not.
	PublicKey          *certinfo.PublicKeyReport `json:"public_key,omitempty"`
	SignatureAlgorithm string                    `json:"signature_algorithm,omitempty"`
	SignatureClass     string                    `json:"signature_classification,omitempty"`
	SignatureReason    string                    `json:"signature_reason,omitempty"`

	// PrivateKey says where its private key is, if known: "in the same
	// file", "in the keystore" or "key file next to it: NAME"; in a
	// Windows store, the key store as for the machine's certificates.
	PrivateKey string `json:"private_key,omitempty"`
}

// KeyFile is one private key file, described from its public part only.
type KeyFile struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`

	// Format: "PKCS #8", "PKCS #1", "SEC1", "OpenSSL DSA", "OpenSSH",
	// "PuTTY", "PEM (OpenSSL's older encrypted form)", or "SSH" for a key
	// described from its .pub file (DescribedFrom).
	Format string `json:"format"`

	// Algorithm ("RSA", "ECDSA", "Ed25519", "ML-DSA-65"...) with Bits and
	// Curve; "" when only the secret would tell (encrypted PKCS #8).
	Algorithm         string `json:"algorithm,omitempty"`
	Bits              int    `json:"bits,omitempty"`
	Curve             string `json:"curve,omitempty"`
	SSHType           string `json:"ssh_type,omitempty"`
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`

	// Encrypted is "yes" or "no" (a password protects the key), or ""
	// when the key file itself was not opened.
	Encrypted     string `json:"encrypted,omitempty"`
	DescribedFrom string `json:"described_from,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// FilesLeftOut counts the certificate and key files left out for one
// reason.
type FilesLeftOut struct {
	Reason string `json:"reason"`
	Files  int    `json:"files"`
}
