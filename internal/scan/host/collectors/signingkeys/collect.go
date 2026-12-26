// Package signingkeys reads the keys the machine trusts to sign the software it
// installs or starts, for the subject of the same name: package-signing keys
// (apt.go, rpm.go, pkg.go, apk.go, pacman.go, flatpak.go, openpgp.go), Secure Boot's (secureboot_*.go, efi.go) and
// the kernel's (kernel*.go). collect.go puts them in the report. They are an
// inventory, graded with the policy's "software-signing" rules, and give no
// readiness answer of their own (the user's choice, 2026-12-13): nearly
// every machine has only RSA or elliptic curve keys here for years to come,
// and only their publishers can change that.
package signingkeys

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

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/scan/host/packages"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the signing keys. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect reads the package managers' signing keys, the kernel's and Secure
// Boot's. It needs the package manager, which an earlier part of the scan
// has put in the report. A key has expired if it had by the time the scan
// started.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	now := report.ScanStarted
	if root == "" {
		root = "/"
	}
	keyrings := []Keyring{}
	apt, unsigned := AptKeyrings(root)
	keyrings = append(keyrings, apt...)
	report.UnsignedRepositories = append(report.UnsignedRepositories, unsigned...)
	if report.PackageManager == packages.ManagerRPM && root == "/" {
		if rpm := packages.FindRPM(report.Machine.OSID); rpm != nil {
			imported, err := rpm.ImportedKeys()
			if err != nil {
				report.Problems = append(report.Problems, "Package-signing keys: "+err.Error())
			} else if len(imported) > 0 {
				keyrings = append(keyrings, Keyring{Manager: "rpm", Path: "rpm database", Inline: imported})
			}
		}
	}
	rpm, unsigned := RPMKeyrings(root)
	keyrings = append(keyrings, rpm...)
	report.UnsignedRepositories = append(report.UnsignedRepositories, unsigned...)
	if report.Machine.OS == "freebsd" || root != "/" {
		pkg := PkgKeyrings(root, report.Machine.OSVersion)
		keyrings = append(keyrings, pkg.Keyrings...)
		report.UnsignedRepositories = append(report.UnsignedRepositories, pkg.Unsigned...)
	}
	for _, read := range []func(string) ([]Keyring, []string){ApkKeyrings, PacmanKeyrings, FlatpakKeyrings, OSTreeKeyrings} {
		found, unsigned := read(root)
		keyrings = append(keyrings, found...)
		report.UnsignedRepositories = append(report.UnsignedRepositories, unsigned...)
	}
	report.SigningKeys = signingKeysFrom(root, keyrings, now)

	if report.Machine.OS == "linux" {
		report.KernelKeys = kernelKeysReport(ReadKernelKeys(root))
	}
	if system := report.Machine.OS; system == "linux" || system == "windows" || system == "freebsd" {
		report.SecureBoot = secureBootFrom(ReadSecureBoot(root), now)
	}
}

// signingKeysFrom reads each keyring and lists its keys, each key once
// with every file it was found in.
func signingKeysFrom(root string, keyrings []Keyring, now time.Time) []signingreport.Key {
	keys := []signingreport.Key{}
	at := map[string]int{} // a key's place in keys, by manager and fingerprint
	add := func(key signingreport.Key, source signingreport.KeySource) {
		id := key.Manager + " " + key.Fingerprint
		if key.Fingerprint == "" {
			id = key.Manager + " file " + source.File
		}
		if i, seen := at[id]; seen {
			// Of two copies, one may be older than the key's renewal: the
			// machine accepts the key if either copy is still good.
			if keys[i].Expired && !key.Expired && !keys[i].Revoked {
				trustedBy := keys[i].TrustedBy
				keys[i] = key
				keys[i].TrustedBy = trustedBy
			}
			keys[i].TrustedBy = append(keys[i].TrustedBy, source)
			return
		}
		key.TrustedBy = []signingreport.KeySource{source}
		at[id] = len(keys)
		keys = append(keys, key)
	}

	for _, keyring := range keyrings {
		source := signingreport.KeySource{File: keyring.Path, Repositories: keyring.Repositories, AllRepositories: keyring.AllRepositories}
		if keyring.Fingerprint != "" { // FreeBSD pkg: only a fingerprint
			add(signingreport.Key{Manager: keyring.Manager, Fingerprint: keyring.Fingerprint,
				NotRead: "only its SHA-256 fingerprint is kept on the machine; the repository sends the key itself"}, source)
			continue
		}
		if keyring.Problem != "" {
			add(signingreport.Key{Manager: keyring.Manager, NotRead: keyring.Problem}, source)
			continue
		}
		data := keyring.Inline
		if data == nil {
			var err error
			data, err = regularfile.Read(filepath.Join(root, keyring.Path))
			if err != nil {
				why := "could not be read: " + err.Error()
				if errors.Is(err, os.ErrNotExist) {
					why = "the file is missing, so its repositories cannot be used"
				}
				add(signingreport.Key{Manager: keyring.Manager, NotRead: why}, source)
				continue
			}
		}
		if keyring.Manager == "pkg" || keyring.Manager == "apk" { // a file with one PEM public key
			algorithm, bits, curve, err := ReadPEMPublicKey(data)
			key := signingreport.Key{Manager: keyring.Manager, Algorithm: algorithm, Bits: scalar.Bits(bits), Curve: curve}
			if err != nil {
				key.NotRead = "not read: " + err.Error()
			}
			add(key, source)
			continue
		}
		found, err := ReadKeyring(data)
		if err != nil {
			add(signingreport.Key{Manager: keyring.Manager, NotRead: "not read: " + err.Error()}, source)
		}
		for _, k := range found {
			if keyring.Trusted != nil && !keyring.Trusted[k.Fingerprint] && !keyring.Trusted[k.Primary] {
				continue
			}
			add(signingreport.Key{
				Manager: keyring.Manager, Algorithm: k.Algorithm, Bits: scalar.Bits(k.Bits), Curve: k.Curve,
				Fingerprint: k.Fingerprint, Name: k.UserID, Subkey: k.Subkey,
				Created: k.Created, Expires: k.Expires, Revoked: k.Revoked,
				Expired: !k.Expires.IsZero() && now.After(k.Expires),
			}, source)
		}
	}
	return keys
}

// secureBootFrom turns what was read into the report's form.
func secureBootFrom(read *SecureBoot, now time.Time) *signingreport.SecureBoot {
	if read == nil {
		return nil
	}
	result := &signingreport.SecureBoot{State: read.State, Note: read.Problem}
	switch {
	case read.NotUEFI:
		result.State = "not UEFI"
		result.Note = "the machine starts with BIOS, the older way, which has no Secure Boot"
		return result
	case result.State == "":
		result.State = "not read"
	}
	for _, name := range VariableOrder {
		data, set := read.Variables[name]
		if !set {
			continue
		}
		entries, err := ParseSignatureLists(data)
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
func missing2023(keys []signingreport.SecureBootKey) bool {
	has2011, has2023 := false, false
	for _, k := range keys {
		if !strings.Contains(k.Subject, "O=Microsoft Corporation") {
			continue
		}
		name := certinfo.ShortName(k.Subject)
		has2011 = has2011 || strings.HasSuffix(name, " 2011")
		has2023 = has2023 || strings.HasSuffix(name, " 2023")
	}
	return has2011 && !has2023
}

// secureBootKey describes one certificate or bare RSA key.
func secureBootKey(variable string, entry SignatureEntry, now time.Time) signingreport.SecureBootKey {
	key := signingreport.SecureBootKey{Variable: variable, Owner: entry.Owner, Kind: entry.Kind}
	if entry.Kind == "RSA-2048" { // the 256-byte modulus alone
		key.PublicKey = &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(new(big.Int).SetBytes(entry.Data).BitLen())}
		sum := sha256.Sum256(entry.Data)
		key.SHA256Fingerprint = hex.EncodeToString(sum[:])
		return key
	}
	certificate, err := x509.ParseCertificate(entry.Data)
	if err != nil {
		key.NotRead = "the certificate could not be read: " + err.Error()
		return key
	}
	described := certinfo.DescribePublicKey(certificate)
	sum := sha256.Sum256(certificate.Raw)
	key.Subject, key.Issuer = certinfo.DistinguishedName(certificate.Subject), certinfo.DistinguishedName(certificate.Issuer)
	key.NotBefore, key.NotAfter = certificate.NotBefore, certificate.NotAfter
	key.PastNotAfter = now.After(certificate.NotAfter)
	key.SHA256Fingerprint = hex.EncodeToString(sum[:])
	key.SerialNumber = certificate.SerialNumber.Text(16)
	key.PublicKey = &described
	key.SignatureAlgorithm = certinfo.SignatureAlgorithmName(certificate)
	return key
}

// joinNote adds a sentence to a note.
func joinNote(note, more string) string {
	if note == "" {
		return more
	}
	return note + "; " + more
}

// kernelKeysReport turns what was read into the report's form.
func kernelKeysReport(read *KernelKeys) *signingreport.KernelKeys {
	if read == nil {
		return nil
	}
	r := &signingreport.KernelKeys{Kernel: read.Release, Refused: read.Refused, Note: read.NotRead}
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
		r.Keys = append(r.Keys, signingreport.KernelKey{Keyring: k.Keyring, Name: k.Name, KeyID: k.KeyID,
			Algorithm: k.Algorithm, Bits: scalar.Bits(curveBits(k.Curve)), Curve: k.Curve})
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
