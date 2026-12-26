// Package trustreport is the part of a machine's report about the certificate
// authorities it trusts, and those it refuses.
package trustreport

import (
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
)

// StoreSystem is the Kind of the system's own trust store, for the
// reports. The trust store reader (package collectors/truststore) has it as
// KindSystem.
const StoreSystem = "system"

// StoreApplication is the Kind of a list that a program or package carries for itself
// (KindApplicationBundle there).
const StoreApplication = "application CA bundle"

// Store is one list of trusted CAs.
type Store struct {
	// Kind is "system" (the system's own store, or on Windows one of the
	// registry stores), "OpenSSL CA file" (an OpenSSL's
	// OPENSSLDIR/cert.pem), "OpenSSL CA folder" (its certs/ folder of
	// hash-named files), "Java cacerts" or "Java jssecacerts" (a Java
	// installation's own list, lib/security/cacerts, or jssecacerts,
	// which Java uses instead when it exists), or "application CA bundle"
	// (a list that a program or package carries, such as Python's certifi,
	// found by the disk search).
	Kind string `json:"kind"`
	Path string `json:"path"`

	// AlsoAt lists other files or folders holding exactly the same
	// certificates (links, or an OpenSSL's cert.pem that is the system
	// store), which are not listed again.
	AlsoAt []string `json:"also_at"`

	// Links are the names in AlsoAt that are symbolic links to this
	// store's file or folder; the rest of AlsoAt are separate copies of
	// the same certificates.
	Links []string `json:"links"`

	// UsedBy lists the OpenSSL libraries for which this is the default
	// CA file or folder, and the Java installations whose trust store it
	// is. (Other libraries, such as GnuTLS, are built to use the system
	// store; see Note.)
	UsedBy []string `json:"used_by"`

	Note string `json:"note,omitempty"`

	// Roots are the root CAs trusted, in the store's order.
	Roots []Root `json:"roots"`

	// AddedLocally counts the roots an administrator added (see
	// Root.Source). ExpiredLeftOut and NotSelfSignedLeftOut count
	// the certificates left out of Roots.
	AddedLocally         int `json:"added_locally"`
	ExpiredLeftOut       int `json:"expired_left_out"`
	NotSelfSignedLeftOut int `json:"not_self_signed_left_out"`

	// NotInSystemStore counts the roots this store trusts that the
	// system store does not: programs using it trust a different list
	// from the rest of the system, and an old copy can still trust roots
	// the system has since dropped. Only for Java lists and CA bundles,
	// and not on Windows, whose AuthRoot holds only the roots fetched so
	// far. Which roots they are is in Roots, marked NotInSystemStore.
	NotInSystemStore int `json:"not_in_system_store"`

	// MissingAddedLocally lists the CAs added locally that this Java
	// store does not have (Temurin and other builds ship their own
	// cacerts), so Java programs using it do not trust them, unless they
	// are imported with keytool or the program names another trust
	// store.
	MissingAddedLocally []MissingRoot `json:"missing_added_locally"`
}

// MissingRoot is a CA added locally that a Java trust store lacks.
type MissingRoot struct {
	Subject           string `json:"subject"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`
	AddedIn           string `json:"added_in"` // the file it was added from
}

// InContainers is a trust store of images or a container: the system's there, which is what
// most programs in it trust, or a list that one program carries for itself.
type InContainers struct {
	// Path is the file: its place on the machine for one in images or in a container's own
	// files, and in the container for one that Container names, as something is mounted
	// over it.
	Path      string `json:"path"`
	Container string `json:"container,omitempty"`

	// CarriedByProgram says that a program or package there carries the list, such as Python's
	// certifi or Node.js. It is not the system's.
	CarriedByProgram bool `json:"carried_by_program"`

	// Roots are the root CAs trusted, by SHA-256 fingerprint, in the store's order. Each is
	// described in one of the machine's stores or in the report's container_roots.
	Roots []string `json:"roots"`

	// AddedLocally are those of them that were added to the distribution's list.
	AddedLocally []AddedRoot `json:"added_locally"`

	// These count the certificates left out of Roots.
	ExpiredLeftOut       int `json:"expired_left_out"`
	NotSelfSignedLeftOut int `json:"not_self_signed_left_out"`
}

// AddedRoot is a root that somebody added in an image or a container.
type AddedRoot struct {
	SHA256Fingerprint string `json:"sha256_fingerprint"`
	AddedFrom         string `json:"added_from"` // the file there
}

// Root is one root CA in a trust store.
type Root struct {
	Subject           string    `json:"subject"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	SubjectKeyID      string    `json:"subject_key_id,omitempty"` // hex; links it to the certificates it issued
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`

	// SignatureAlgorithm is shown for information only: a root signs
	// itself, and nothing relies on that signature.
	SignatureAlgorithm string `json:"signature_algorithm"`

	// PublicKey is the root's key, classified with the policy's
	// "certificate-authority-root" rules.
	PublicKey certinfo.PublicKeyReport `json:"public_key"`

	// NotACA is true for a self-signed certificate that is not a CA
	// certificate, such as a server's own "snakeoil" certificate that
	// Debian keeps in /etc/ssl/certs (and so in OpenSSL's CA folder). It
	// is trusted only as itself.
	NotACA bool `json:"not_a_ca"`

	// NotInSystemStore: the system store does not trust this root (set
	// for Java lists and CA bundles only; see Store.NotInSystemStore).
	NotInSystemStore bool `json:"not_in_system_store"`

	// Source is "distribution" (from the system's, or Microsoft's, list
	// of CAs), "added locally", or on Windows "group policy" or "Active
	// Directory"; AddedFrom is the file (or registry store) it was added
	// from.
	Source    string `json:"source"`
	AddedFrom string `json:"added_from,omitempty"`

	// Windows only: the name Windows shows, the uses the root is trusted
	// for (none listed: every use its certificate allows), and Microsoft's
	// limits on trusting it, such as "not trusted for server
	// authentication in certificates issued after 2021-02-01".
	FriendlyName string   `json:"friendly_name,omitempty"`
	TrustedFor   []string `json:"trusted_for"`
	Limits       []string `json:"limits"`

	// SerialNumber (hexadecimal) and Details (everything else the
	// certificate says, the whole certificate included; see
	// certinfo.CertificateDetails) are kept only for roots that are not in
	// the distribution's (or Microsoft's) list, private CAs, and for
	// certificates that are not CA certificates at all (NotACA: a server's
	// own certificate kept among the roots): neither can be looked up
	// anywhere else. A listed root is public and its fingerprint names it
	// exactly, so keeping hundreds of them in every result would add
	// nothing.
	SerialNumber string                       `json:"serial_number,omitempty"`
	Details      *certinfo.CertificateDetails `json:"details"`
}

// RefusedCAs is a list of CAs the administrator (or distribution) has
// refused on purpose, and how many certificates it holds.
type RefusedCAs struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
	Note  string `json:"note,omitempty"`
}

// Sources of a root: from the system's (or Microsoft's) list, added
// locally by an administrator, or, on Windows, set by group policy or
// Active Directory.
const (
	SourceDistribution    = "distribution"
	SourceAddedLocally    = "added locally"
	SourceGroupPolicy     = "group policy"
	SourceActiveDirectory = "Active Directory"
)

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	// Certificates and keys; the item is the SHA-256 fingerprint unless
	// said otherwise. A certificate's role is fixed by the certificate, so
	// the fingerprint decides the verdict.
	PartTrustedRoot = "trusted_root_key"
)

// RootName names a root in the findings: its subject, or its fingerprint
// if it has none.
func RootName(r Root) string {
	if strings.TrimSpace(r.Subject) != "" {
		return r.Subject
	}
	return "SHA-256 " + r.SHA256Fingerprint
}
