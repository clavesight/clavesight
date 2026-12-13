package hostscan

// The keys the machine trusts to sign the software it installs or starts
// (host/signingkeys): package-signing keys and Secure Boot's keys. They
// are an inventory, graded with the policy's "software-signing" rules
// (apply.go), and give no readiness answer of their own (the user's
// choice, 2026-12-13): nearly every machine has only RSA or elliptic
// curve keys here for years to come, and only their publishers can
// change that.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/host/packages"
	"github.com/clavesight/clavesight/host/signingkeys"
	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// SigningKey is one key a package manager trusts: an OpenPGP key (apt,
// rpm), its signing subkeys listed on their own, or one of FreeBSD pkg's
// trusted keys.
type SigningKey struct {
	// Manager is "apt", "rpm" or "pkg".
	Manager string `json:"manager"`

	// Algorithm is "RSA", "DSA", "ECDSA" (with Curve), "Ed25519",
	// "ML-DSA-65+Ed25519" and so on; empty when NotRead says why it is
	// not known.
	Algorithm string `json:"algorithm,omitempty"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`
	NotRead   string `json:"not_read,omitempty"`

	// Fingerprint is the OpenPGP fingerprint (or, for pkg, the SHA-256
	// fingerprint its settings hold). Name is the key's user ID ("Debian
	// Archive Automatic Signing Key (13/trixie) <ftpmaster@debian.org>").
	// A subkey has its primary key's name, and Subkey set.
	Fingerprint string `json:"fingerprint,omitempty"`
	Name        string `json:"name,omitempty"`
	Subkey      bool   `json:"subkey,omitempty"`

	Created time.Time `json:"created,omitzero"`
	Expires time.Time `json:"expires,omitzero"`
	// An expired or revoked key no longer signs anything the machine
	// accepts: it is listed but not graded.
	Expired bool `json:"expired,omitempty"`
	Revoked bool `json:"revoked,omitempty"`

	// TrustedBy lists the files (or the rpm database) it was found in,
	// with the repositories that use each.
	TrustedBy []KeySource `json:"trusted_by"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// KeySource is a file a signing key was found in.
type KeySource struct {
	File string `json:"file"`
	// Repositories use the file; for apt's global keyrings
	// (/etc/apt/trusted.gpg.d) these are the repositories that name no
	// keyring of their own, and AllRepositories is set.
	Repositories    []string `json:"repositories,omitempty"`
	AllRepositories bool     `json:"all_repositories,omitempty"`
}

// SecureBootReport is Secure Boot's state and the keys it trusts.
type SecureBootReport struct {
	// State is "on", "off", "setup mode" (no platform key: anything can
	// enrol keys), "not UEFI" (the machine starts the older way, with no
	// Secure Boot) or "not read".
	State string `json:"state"`
	Note  string `json:"note,omitempty"`

	// Keys are the certificates and bare keys in PK, KEK, db and shim's
	// MokListRT.
	Keys []SecureBootKey `json:"keys,omitempty"`
	// AllowedHashes counts the boot programs db allows by their hash
	// rather than a signature. RefusedHashes and RefusedCertificates
	// count dbx's (and MokListXRT's) entries: what is refused.
	AllowedHashes       int `json:"allowed_hashes,omitempty"`
	RefusedHashes       int `json:"refused_hashes,omitempty"`
	RefusedCertificates int `json:"refused_certificates,omitempty"`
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
	PastNotAfter bool `json:"past_not_after,omitempty"`

	PublicKey          *tlsscan.PublicKeyReport `json:"public_key,omitempty"`
	SignatureAlgorithm string                   `json:"signature_algorithm,omitempty"`
}

// collectSigningKeys reads the package managers' signing keys and Secure
// Boot's.
func collectSigningKeys(report *Report, root string, now time.Time) {
	if root == "" {
		root = "/"
	}
	keyrings := []signingkeys.Keyring{}
	keyrings = append(keyrings, signingkeys.AptKeyrings(root)...)
	if report.PackageManager == packages.ManagerRPM && root == "/" {
		if rpm := packages.FindRPM(report.Machine.OSID); rpm != nil {
			imported, err := rpm.ImportedKeys()
			if err != nil {
				report.Problems = append(report.Problems, "Package-signing keys: "+err.Error())
			} else if len(imported) > 0 {
				keyrings = append(keyrings, signingkeys.Keyring{Manager: "rpm", Path: "rpm database", Inline: imported})
			}
		}
	}
	keyrings = append(keyrings, signingkeys.RPMKeyrings(root)...)
	if report.Machine.OS == "freebsd" || root != "/" {
		pkg := signingkeys.PkgKeyrings(root, report.Machine.OSVersion)
		keyrings = append(keyrings, pkg.Keyrings...)
		report.UnsignedRepositories = append(report.UnsignedRepositories, pkg.Unsigned...)
	}
	report.SigningKeys = signingKeysFrom(root, keyrings, now)

	if report.Machine.OS == "linux" {
		report.KernelKeys = kernelKeysReport(signingkeys.ReadKernelKeys(root))
	}
	if system := report.Machine.OS; system == "linux" || system == "windows" || system == "freebsd" {
		report.SecureBoot = secureBootFrom(signingkeys.ReadSecureBoot(root), now)
	}
}

// signingKeysFrom reads each keyring and lists its keys, each key once
// with every file it was found in.
func signingKeysFrom(root string, keyrings []signingkeys.Keyring, now time.Time) []SigningKey {
	keys := []SigningKey{}
	at := map[string]int{} // a key's place in keys, by manager and fingerprint
	add := func(key SigningKey, source KeySource) {
		id := key.Manager + " " + key.Fingerprint
		if key.Fingerprint == "" {
			id = key.Manager + " file " + source.File
		}
		if i, seen := at[id]; seen {
			keys[i].TrustedBy = append(keys[i].TrustedBy, source)
			return
		}
		key.TrustedBy = []KeySource{source}
		at[id] = len(keys)
		keys = append(keys, key)
	}

	for _, keyring := range keyrings {
		source := KeySource{File: keyring.Path, Repositories: keyring.Repositories, AllRepositories: keyring.AllRepositories}
		if keyring.Fingerprint != "" { // FreeBSD pkg: only a fingerprint
			add(SigningKey{Manager: keyring.Manager, Fingerprint: keyring.Fingerprint,
				NotRead: "only its SHA-256 fingerprint is kept on the machine; the repository sends the key itself"}, source)
			continue
		}
		data := keyring.Inline
		if data == nil {
			var err error
			data, err = os.ReadFile(filepath.Join(root, keyring.Path))
			if err != nil {
				why := "could not be read: " + err.Error()
				if errors.Is(err, os.ErrNotExist) {
					why = "the file is missing, so its repositories cannot be used"
				}
				add(SigningKey{Manager: keyring.Manager, NotRead: why}, source)
				continue
			}
		}
		if keyring.Manager == "pkg" { // a "pubkey" file: a PEM public key
			algorithm, bits, curve, err := signingkeys.ReadPEMPublicKey(data)
			key := SigningKey{Manager: "pkg", Algorithm: algorithm, Bits: bits, Curve: curve}
			if err != nil {
				key.NotRead = "not read: " + err.Error()
			}
			add(key, source)
			continue
		}
		found, err := signingkeys.ReadKeyring(data)
		if err != nil {
			add(SigningKey{Manager: keyring.Manager, NotRead: "not read: " + err.Error()}, source)
		}
		for _, k := range found {
			add(SigningKey{
				Manager: keyring.Manager, Algorithm: k.Algorithm, Bits: k.Bits, Curve: k.Curve,
				Fingerprint: k.Fingerprint, Name: k.UserID, Subkey: k.Subkey,
				Created: k.Created, Expires: k.Expires, Revoked: k.Revoked,
				Expired: !k.Expires.IsZero() && now.After(k.Expires),
			}, source)
		}
	}
	return keys
}

// secureBootFrom turns what was read into the report's form.
func secureBootFrom(read *signingkeys.SecureBoot, now time.Time) *SecureBootReport {
	if read == nil {
		return nil
	}
	result := &SecureBootReport{State: read.State, Note: read.Problem}
	switch {
	case read.NotUEFI:
		result.State = "not UEFI"
		result.Note = "the machine starts with BIOS, the older way, which has no Secure Boot"
		return result
	case result.State == "":
		result.State = "not read"
	}
	for _, name := range signingkeys.VariableOrder {
		data, set := read.Variables[name]
		if !set {
			continue
		}
		entries, err := signingkeys.ParseSignatureLists(data)
		if err != nil {
			result.Note = joinNote(result.Note, name+" could not be read fully: "+err.Error())
		}
		refused := name == "dbx" || name == "MokListXRT"
		for _, entry := range entries {
			switch {
			case refused && entry.Kind == "X.509":
				result.RefusedCertificates++
			case refused:
				result.RefusedHashes++
			case entry.Kind == "X.509" || entry.Kind == "RSA-2048":
				result.Keys = append(result.Keys, secureBootKey(name, entry, now))
			default:
				result.AllowedHashes++
			}
		}
	}
	if missing2023(result.Keys) {
		result.Note = joinNote(result.Note, "Microsoft's 2011 certificates are here without their 2023 replacements: "+
			"they passed their end dates in 2026, and boot software Microsoft signs from now on will not start")
	}
	return result
}

// missing2023 says whether Microsoft's 2011 Secure Boot certificates are
// trusted but none of the 2023 ones that replace them ("Windows UEFI CA
// 2023", "Microsoft UEFI CA 2023", "Microsoft Corporation KEK 2K CA
// 2023"). Microsoft signs new boot software only with those.
func missing2023(keys []SecureBootKey) bool {
	has2011, has2023 := false, false
	for _, k := range keys {
		if !strings.Contains(k.Subject, "O=Microsoft Corporation") {
			continue
		}
		name := shortName(k.Subject)
		has2011 = has2011 || strings.HasSuffix(name, " 2011")
		has2023 = has2023 || strings.HasSuffix(name, " 2023")
	}
	return has2011 && !has2023
}

// secureBootKey describes one certificate or bare RSA key.
func secureBootKey(variable string, entry signingkeys.SignatureEntry, now time.Time) SecureBootKey {
	key := SecureBootKey{Variable: variable, Owner: entry.Owner, Kind: entry.Kind}
	if entry.Kind == "RSA-2048" { // the 256-byte modulus alone
		key.PublicKey = &tlsscan.PublicKeyReport{Algorithm: "RSA", Bits: new(big.Int).SetBytes(entry.Data).BitLen()}
		sum := sha256.Sum256(entry.Data)
		key.SHA256Fingerprint = hex.EncodeToString(sum[:])
		return key
	}
	certificate, err := x509.ParseCertificate(entry.Data)
	if err != nil {
		key.NotRead = "the certificate could not be read: " + err.Error()
		return key
	}
	described := tlsscan.DescribePublicKey(certificate)
	sum := sha256.Sum256(certificate.Raw)
	key.Subject, key.Issuer = certificate.Subject.String(), certificate.Issuer.String()
	key.NotBefore, key.NotAfter = certificate.NotBefore, certificate.NotAfter
	key.PastNotAfter = now.After(certificate.NotAfter)
	key.SHA256Fingerprint = hex.EncodeToString(sum[:])
	key.SerialNumber = certificate.SerialNumber.Text(16)
	key.PublicKey = &described
	key.SignatureAlgorithm = tlsscan.SignatureAlgorithmName(certificate)
	return key
}

// joinNote adds a sentence to a note.
func joinNote(note, more string) string {
	if note == "" {
		return more
	}
	return note + "; " + more
}

// KernelKeysReport is how the Linux kernel checks the modules (drivers)
// it loads, and the keys it trusts for that.
type KernelKeysReport struct {
	Kernel string `json:"kernel"`
	// ModuleSignatures is "required", "checked, not required" (an
	// unsigned module still loads, and marks the kernel "tainted"), "not
	// checked" or "not known"; RequiredBy says what makes them required.
	ModuleSignatures string `json:"module_signatures"`
	RequiredBy       string `json:"required_by,omitempty"`
	// Hash is the hash the kernel's own modules were signed with
	// ("SHA-512"), classified by the policy.
	Hash               string `json:"hash,omitempty"`
	HashClassification string `json:"hash_classification,omitempty"`
	HashReason         string `json:"hash_reason,omitempty"`

	Keys []KernelKey `json:"keys,omitempty"`
	// Refused counts the entries in the kernel's .blacklist keyring.
	Refused int    `json:"refused,omitempty"`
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
	Algorithm      string `json:"algorithm"`
	Bits           int    `json:"bits,omitempty"`
	Curve          string `json:"curve,omitempty"`
	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// kernelKeysReport turns what was read into the report's form.
func kernelKeysReport(read *signingkeys.KernelKeys) *KernelKeysReport {
	if read == nil {
		return nil
	}
	r := &KernelKeysReport{Kernel: read.Release, Refused: read.Refused, Note: read.NotRead}
	required := []string{}
	if read.Forced {
		required = append(required, "the kernel's build (CONFIG_MODULE_SIG_FORCE)")
	}
	if read.SigEnforce && !read.Forced { // the build setting also shows as sig_enforce
		required = append(required, "module.sig_enforce")
	}
	if read.Lockdown == "integrity" || read.Lockdown == "confidentiality" {
		required = append(required, "lockdown ("+read.Lockdown+")")
	}
	switch {
	case len(required) > 0:
		r.ModuleSignatures, r.RequiredBy = "required", strings.Join(required, ", ")
	case !read.Settings:
		r.ModuleSignatures = "not known"
	case read.ModuleSigning:
		r.ModuleSignatures = "checked, not required"
	default:
		r.ModuleSignatures = "not checked"
	}
	if read.Hash != "" {
		r.Hash = hashName(read.Hash)
	}
	for _, k := range read.Keys {
		r.Keys = append(r.Keys, KernelKey{Keyring: k.Keyring, Name: k.Name, KeyID: k.KeyID,
			Algorithm: k.Algorithm, Bits: curveBits(k.Curve), Curve: k.Curve})
	}
	return r
}

// curveBits is a NIST curve's size, from its name ("P-384": 384).
func curveBits(curve string) int {
	bits, _ := strconv.Atoi(strings.TrimPrefix(curve, "P-"))
	return bits
}

// hashName turns the kernel's hash names ("sha512", "sha3-256") into
// the policy's ("SHA-512", "SHA3-256").
func hashName(name string) string {
	upper := strings.ToUpper(name)
	if strings.HasPrefix(upper, "SHA3") {
		return upper
	}
	if rest, found := strings.CutPrefix(upper, "SHA"); found && !strings.HasPrefix(rest, "-") {
		return "SHA-" + rest
	}
	return upper
}
