// Package certificates reads the certificates a machine presents to
// others, and says where their private keys are: a web server's, Remote
// Desktop's, a client certificate. (The trust stores, the CAs a machine
// trusts, are package truststore.)
//
// On Windows they are in the registry, under
// SOFTWARE\Microsoft\SystemCertificates\<store>\Certificates\<thumbprint>,
// each a "Blob" of properties (package truststore reads them): the
// certificate itself, and a key provider property that says which key
// store holds the private key, if any. For a user, the same keys are under
// HKEY_USERS\<SID>\Software\Microsoft\SystemCertificates.
//
// Only facts about the certificate are read. The private key is never
// opened: what is known of it comes from the provider's name.
//
// This file works from registry values through the Registry interface, so
// it is tested with captured values on any system; system_windows.go reads
// the real registry.
package certificates

import (
	"crypto/x509"
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
)

// Registry reads one registry root: the machine's, or one user's.
type Registry interface {
	// SubKeys lists the keys directly under a key.
	SubKeys(key string) []string
	// Binary reads a REG_BINARY value.
	Binary(key, name string) (value []byte, found bool)
}

// Where the private key of a certificate is.
const (
	KeyNone     = "none on this machine"
	KeySoftware = "software key store"
	KeyTPM      = "TPM"
	KeySmart    = "smart card"
	KeyOther    = "other provider"
)

// Own is one certificate the machine holds for its own use.
type Own struct {
	// Store is where it was found, for example
	// HKLM\SOFTWARE\Microsoft\SystemCertificates\MY.
	Store string
	// Owner is "machine", or "user <SID>".
	Owner string

	Certificate  *x509.Certificate
	FriendlyName string
	Thumbprint   string // SHA-1, as Windows names it

	// Key says where the private key is (the Key... words), and Provider
	// names the key store's provider (for example "Microsoft Platform
	// Crypto Provider"), when the certificate has one.
	Key      string
	Provider string

	// Services lists the services whose configuration names this
	// certificate (services.go); Linux and FreeBSD only.
	Services []ServiceUse
}

// ownStores are the stores of a machine's (or a user's) own certificates:
// Personal, IIS's web hosting store, and Remote Desktop's.
var ownStores = []string{"MY", "WebHosting", "Remote Desktop"}

const systemCertificates = `SOFTWARE\Microsoft\SystemCertificates`

// poolStores are the stores whose certificates are not listed but used to
// find the issuers of those that are: intermediate and root CAs.
var poolStores = []string{"CA", "ROOT", "AuthRoot"}

// Result is what was read.
type Result struct {
	Certificates []Own
	// Pool holds the CA certificates of the stores read (see poolStores),
	// for building each certificate's chain.
	Pool     []*x509.Certificate
	Problems []string
}

// addProblem records something that could not be read, once: a configuration
// may name the same file several times (HAProxy on each "bind" line), and
// several services may name one file.
func (r *Result) addProblem(problem string) {
	if !slices.Contains(r.Problems, problem) {
		r.Problems = append(r.Problems, problem)
	}
}

// Read reads the own stores of one registry root. hive and owner say where
// it is, for the report ("HKLM", "machine").
func Read(registry Registry, hive, owner string) *Result {
	result := &Result{}
	for _, store := range ownStores {
		key := systemCertificates + `\` + store
		for _, thumbprint := range registry.SubKeys(key + `\Certificates`) {
			place := hive + `\` + key + `\Certificates\` + thumbprint
			certificate, properties, problem := readBlob(registry, key+`\Certificates\`+thumbprint, place)
			if problem != "" {
				result.Problems = append(result.Problems, problem)
				continue
			}
			if certificate == nil {
				continue
			}
			own := Own{
				Store: hive + `\` + key, Owner: owner, Certificate: certificate,
				FriendlyName: certread.FriendlyName(properties),
				Thumbprint:   certread.SHA1Thumbprint(certificate),
			}
			own.Key, own.Provider = keyLocation(properties[certread.PropKeyProviderInfo])
			result.Certificates = append(result.Certificates, own)
		}
	}
	for _, store := range poolStores {
		key := systemCertificates + `\` + store + `\Certificates`
		for _, thumbprint := range registry.SubKeys(key) {
			blob, ok := registry.Binary(key+`\`+thumbprint, "Blob")
			if !ok {
				continue
			}
			if certificate, err := x509.ParseCertificate(certread.BlobProperties(blob)[certread.PropCertificate]); err == nil {
				result.Pool = append(result.Pool, certificate)
			}
		}
	}
	return result
}

// keyLocation reads the key provider property: a CRYPT_KEY_PROV_INFO, with
// its two text pointers turned into offsets from its start:
//
//	offset 0   container name (offset of UTF-16 text)
//	offset 4   provider name  (offset of UTF-16 text)
//	offset 8   provider type, 12 flags, 16 parameter count, 20 parameters,
//	offset 24  key spec
//
// With no property there is no private key on this machine.
func keyLocation(data []byte) (location, provider string) {
	if len(data) < 28 {
		return KeyNone, ""
	}
	provider = textAt(data, binary.LittleEndian.Uint32(data[4:8]))
	switch {
	case strings.Contains(provider, "Platform Crypto Provider"):
		return KeyTPM, provider
	case strings.Contains(provider, "Smart Card"):
		return KeySmart, provider
	case strings.HasPrefix(provider, "Microsoft Software Key Storage Provider"),
		strings.HasPrefix(provider, "Microsoft Enhanced"), strings.HasPrefix(provider, "Microsoft Strong"),
		strings.HasPrefix(provider, "Microsoft Base"), strings.HasPrefix(provider, "Microsoft RSA SChannel"):
		return KeySoftware, provider
	}
	return KeyOther, provider
}

// textAt reads NUL-ended UTF-16 text at an offset, or "" if it is outside
// the data.
func textAt(data []byte, offset uint32) string {
	if uint64(offset) >= uint64(len(data)) {
		return ""
	}
	data = data[offset:]
	units := []uint16{}
	for i := 0; i+1 < len(data); i += 2 {
		unit := binary.LittleEndian.Uint16(data[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}
