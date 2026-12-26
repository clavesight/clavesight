// Package signingreport is the part of a machine's report about the keys it
// trusts to sign software: its package managers', Secure Boot's and the
// kernel's.
package signingreport

import (
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// Key is one key a package manager trusts: an OpenPGP key (apt,
// rpm, pacman, Flatpak, OSTree), its signing subkeys listed on their own, or one of FreeBSD
// pkg's or Alpine apk's trusted keys.
type Key struct {
	// Manager is "apt", "rpm", "pkg", "apk", "pacman", "flatpak" or "ostree".
	Manager string `json:"manager"`

	// Algorithm is "RSA", "DSA", "ECDSA" (with Curve), "Ed25519",
	// "ML-DSA-65+Ed25519" and so on; empty when NotRead says why it is
	// not known.
	Algorithm string      `json:"algorithm,omitempty"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
	NotRead   string      `json:"not_read,omitempty"`

	// Fingerprint is the OpenPGP fingerprint (or, for pkg, the SHA-256
	// fingerprint its settings hold). Name is the key's user ID ("Debian
	// Archive Automatic Signing Key (13/trixie) <ftpmaster@debian.org>").
	// A subkey has its primary key's name, and Subkey set.
	Fingerprint string `json:"fingerprint,omitempty"`
	Name        string `json:"name,omitempty"`
	Subkey      bool   `json:"subkey"`

	Created time.Time `json:"created,omitzero"`
	Expires time.Time `json:"expires,omitzero"`
	// An expired or revoked key no longer signs anything the machine
	// accepts: it is listed but not graded.
	Expired bool `json:"expired"`
	Revoked bool `json:"revoked"`

	// TrustedBy lists the files (or the rpm database) it was found in,
	// with the repositories that use each.
	TrustedBy []KeySource `json:"trusted_by"`
}

// KeySource is a file a signing key was found in.
type KeySource struct {
	File string `json:"file"`
	// Repositories use the file; for apt's global keyrings
	// (/etc/apt/trusted.gpg.d) these are the repositories that name no
	// keyring of their own, and AllRepositories is set.
	Repositories    []string `json:"repositories"`
	AllRepositories bool     `json:"all_repositories"`
}

// SecureBoot is Secure Boot's state and the keys it trusts.
type SecureBoot struct {
	// State is "on", "off", "setup mode" (no platform key: anything can
	// enrol keys), "not UEFI" (the machine starts the older way, with no
	// Secure Boot) or "not read".
	State string `json:"state"`
	Note  string `json:"note,omitempty"`

	// Keys are the certificates and bare keys in PK, KEK, db and shim's
	// MokListRT.
	Keys []SecureBootKey `json:"keys"`
	// AllowedHashes counts the boot programs db allows by their hash
	// rather than a signature. RefusedHashes and RefusedCertificates
	// count dbx's (and MokListXRT's) entries: what is refused.
	AllowedHashes       int `json:"allowed_hashes"`
	RefusedHashes       int `json:"refused_hashes"`
	RefusedCertificates int `json:"refused_certificates"`
}

// SecureBootKey is one certificate or key in a Secure Boot variable.
type SecureBootKey struct {
	// Variable is "PK", "KEK", "db" or "MokListRT"; Owner the entry's
	// owner, named where known ("Microsoft") or as its GUID.
	Variable string `json:"variable"`
	Owner    string `json:"owner,omitempty"`
	// Kind is "X.509" or "RSA-2048" (a bare key, no certificate).
	Kind    string `json:"kind"`
	NotRead string `json:"not_read,omitempty"`

	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before,omitzero"`
	NotAfter          time.Time `json:"not_after,omitzero"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
	SerialNumber      string    `json:"serial_number,omitempty"`
	// PastNotAfter is set when the certificate's end date has passed.
	// Firmware does not check dates (it has no trusted clock), so such a
	// certificate still works, and is still graded; but its owner signs
	// nothing new with it.
	PastNotAfter bool `json:"past_not_after"`

	PublicKey          *certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                    `json:"signature_algorithm,omitempty"`
}

// KernelKeys is how the Linux kernel checks the modules (drivers)
// it loads, and the keys it trusts for that.
type KernelKeys struct {
	Kernel string `json:"kernel"`
	// ModuleSignatures is "required", "checked, not required" (an
	// unsigned module still loads, and marks the kernel "tainted"), "not
	// checked" or "not known"; RequiredBy says what makes them required.
	ModuleSignatures string `json:"module_signatures"`
	RequiredBy       string `json:"required_by,omitempty"`
	// Hash is the hash the kernel's own modules were signed with
	// ("SHA-512"), classified by the policy.
	Hash string `json:"hash,omitempty"`

	Keys []KernelKey `json:"keys"`
	// Refused counts the entries in the kernel's .blacklist keyring.
	Refused int    `json:"refused"`
	Note    string `json:"note,omitempty"`
}

// KernelKey is one key in a kernel keyring, graded as a
// "software-signing" key.
type KernelKey struct {
	// Keyring is ".builtin_trusted_keys" (built into the kernel),
	// ".secondary_trusted_keys" (added later), ".machine" (Machine Owner
	// Keys), ".platform" (the firmware's) or ".ima" (file signatures).
	Keyring string `json:"keyring"`
	Name    string `json:"name"`
	KeyID   string `json:"key_id,omitempty"`
	// Bits is 0 for RSA: the kernel does not show its size.
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartKernelHash    = "kernel_module_hash" // the hash's name
	PartKernelKey     = "kernel_key"         // KernelKeyItem
	PartSigningKey    = "signing_key"        // KeyItem
	PartSecureBootKey = "secure_boot_key"    // SecureBootItem
)

// KernelKeyItem is one of the kernel's keys, as judged.
func KernelKeyItem(keyring, name, key string) string {
	return keyring + ": " + name + " (" + key + ")"
}

// KeyItem is a package-signing key, as judged: its manager,
// fingerprint and key, or where it is trusted if it has no fingerprint.
func KeyItem(k Key, key string) string {
	id := k.Fingerprint
	if id == "" && len(k.TrustedBy) > 0 {
		id = k.TrustedBy[0].File
	}
	return k.Manager + " " + id + " (" + key + ")"
}

// SecureBootItem is a Secure Boot key, as judged.
func SecureBootItem(variable, fingerprint string) string { return variable + ": " + fingerprint }
