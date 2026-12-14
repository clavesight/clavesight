package hostreport

import (
	"time"

	"github.com/clavesight/clavesight/certinfo"
)

// MachineCertificate is one certificate the machine holds for its own use.
type MachineCertificate struct {
	// Store says where it was found (a registry store), and Owner whose it
	// is: "machine", or "user" and the account's SID.
	Store string `json:"store"`
	Owner string `json:"owner"`

	// Container names the running container it is in ("Docker container
	// web"), if it is not the machine's own; Store is then a path inside
	// the container.
	Container string `json:"container,omitempty"`

	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	FriendlyName      string    `json:"friendly_name,omitempty"`
	Uses              []string  `json:"uses"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	Expired           bool      `json:"expired,omitempty"`
	SelfSigned        bool      `json:"self_signed,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	SHA1Thumbprint    string    `json:"sha1_thumbprint"`

	// SerialNumber (hexadecimal), the DNS names, the key identifiers (hex)
	// and Details (everything else the certificate says, the whole
	// certificate included; see certinfo.CertificateDetails), as for a
	// server's certificate. JSON and CBOM only.
	SerialNumber   string                      `json:"serial_number"`
	DNSNames       []string                    `json:"dns_names,omitempty"`
	SubjectKeyID   string                      `json:"subject_key_id,omitempty"`
	AuthorityKeyID string                      `json:"authority_key_id,omitempty"`
	Details        certinfo.CertificateDetails `json:"details"`

	// PublicKey and the signature are classified separately. A
	// self-signed certificate's signature is not classified: nothing
	// relies on it.
	PublicKey          certinfo.PublicKeyReport  `json:"public_key"`
	SignatureAlgorithm string                    `json:"signature_algorithm"`
	IssuerKey          *certinfo.PublicKeyReport `json:"issuer_key,omitempty"`
	SignatureClass     string                    `json:"signature_classification,omitempty"`
	SignatureReason    string                    `json:"signature_reason,omitempty"`

	// Chain is the issuers above it found in the machine's stores, nearest
	// first, up to a root. ChainComplete says the last one is a root.
	Chain         []CertificateLink `json:"chain"`
	ChainComplete bool              `json:"chain_complete"`

	// KeyLocation says where the private key is (the certificates
	// package's Key... words) and KeyProvider names the key store.
	KeyLocation string `json:"private_key"`
	KeyProvider string `json:"key_provider,omitempty"`

	// UsedBy lists the services whose configuration names this
	// certificate (Linux and FreeBSD), and whether each was running.
	UsedBy []CertificateService `json:"used_by"`

	// PostQuantum is ReadyYes, ReadyPartly, ReadyNo or ReadyUnknown for
	// the key, the signature and the chain together; Why says what it is
	// made of.
	PostQuantum string `json:"post_quantum"`
	Why         string `json:"why"`
}

// CertificateService is a service configured to use a certificate.
type CertificateService struct {
	Service string `json:"service"` // "nginx"
	Config  string `json:"config"`  // the configuration file that names the certificate

	// Use says whether the service was running when the scan was made
	// (UseListening, UseRunning, UseNotSeen), and Ports the ports it
	// listens on for other machines. "" if running programs were not
	// checked.
	Use   string `json:"use,omitempty"`
	Ports []int  `json:"ports,omitempty"`
}

// CertificateLink is one issuer above a machine certificate.
type CertificateLink struct {
	Subject            string                   `json:"subject"`
	SHA256Fingerprint  string                   `json:"sha256_fingerprint"`
	Root               bool                     `json:"root,omitempty"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`
	SignatureClass     string                   `json:"signature_classification,omitempty"`
	SignatureReason    string                   `json:"signature_reason,omitempty"`

	// The rest of the certificate, as for MachineCertificate. JSON and
	// CBOM only.
	Issuer         string                      `json:"issuer"`
	SerialNumber   string                      `json:"serial_number"`
	NotBefore      time.Time                   `json:"not_before"`
	NotAfter       time.Time                   `json:"not_after"`
	SubjectKeyID   string                      `json:"subject_key_id,omitempty"`
	AuthorityKeyID string                      `json:"authority_key_id,omitempty"`
	Details        certinfo.CertificateDetails `json:"details"`
}

// KeyLocationText says where the private key is, with the provider.
func (c MachineCertificate) KeyLocationText() string {
	if c.KeyProvider != "" {
		return "private key: " + c.KeyLocation + ", " + c.KeyProvider
	}
	return "private key: " + c.KeyLocation
}
