package hostscan

// Certificates and private keys found in files by the disk search: an
// inventory of what is on disk, beyond the certificates the machine
// presents (certificates.go). Decided with the user, 2026-12-13:
//
//   - Certificate files are named .pem .crt .cer .cert .der (PEM or DER)
//     or .p12 .pfx .jks .keystore (keystores); key files .key .p8 .pk8
//     .ppk or id_* (SSH), and a .pem or .der can hold a key too.
//   - Left out, and counted by why: files in documentation, test and
//     example folders and in language package folders (node_modules...),
//     inside container images, CA lists the trust stores read, CA bundles
//     (more than 20 certificates), copies of certificates in the trust
//     stores, and the machine's own certificates and their key files
//     (listed already).
//   - Files in users' home folders are searched, and marked as theirs.
//   - Private keys are described from their public part only (package
//     keyfiles). A key with a certificate beside it is shown with the
//     certificate; an SSH key with its .pub beside it is described from
//     the .pub.
//   - None of this changes the machine's Certificates answer, which is
//     about what the machine presents.

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/host/certificates"
	"github.com/clavesight/clavesight/host/containers"
	"github.com/clavesight/clavesight/host/keyfiles"
	"github.com/clavesight/clavesight/host/truststore"
	"github.com/clavesight/clavesight/protocols/tlsscan"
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
	PublicKey          *tlsscan.PublicKeyReport `json:"public_key,omitempty"`
	SignatureAlgorithm string                   `json:"signature_algorithm,omitempty"`
	SignatureClass     string                   `json:"signature_classification,omitempty"`
	SignatureReason    string                   `json:"signature_reason,omitempty"`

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

// Why files are left out, in the order the report lists them.
const (
	leftTrustLists = "CA lists, read with the trust stores"
	leftBundles    = "CA bundles (more than 20 certificates)"
	leftTrusted    = "copies of certificates in the trust stores"
	leftMachine    = "the machine's own certificates, listed with them"
	leftRefused    = "CAs refused on purpose, counted with the trust stores"
	leftDocs       = "in documentation folders"
	leftTests      = "in test and example folders"
	leftPackages   = "in language package folders (node_modules, site-packages, vendor...)"
	leftContainers = "inside container images"
	leftUnreadable = "could not be read (run as administrator, root)"
)

var leftOutOrder = []string{leftTrustLists, leftBundles, leftTrusted, leftMachine, leftRefused, leftDocs, leftTests,
	leftPackages, leftContainers, leftUnreadable}

// testFolders and packageFolders are folder names whose certificates and
// keys are left out: test data, examples, and the files that come with
// other people's code.
var (
	testFolders = map[string]bool{"test": true, "tests": true, "testdata": true, "test-data": true, "testing": true,
		"__tests__": true, "fixtures": true, "example": true, "examples": true, "sample": true, "samples": true,
		"demo": true, "demos": true}
	packageFolders = map[string]bool{"node_modules": true, "site-packages": true, "dist-packages": true,
		"vendor": true, "gems": true}
)

// mayBeInventoryFile says, by its name, whether the disk search should
// look at a file for the inventory.
func mayBeInventoryFile(path string) bool {
	return certificates.MayBeCertificateFile(path) || keyfiles.MayBeKey(path)
}

// addInventoryFile is called by the disk search for a file whose name
// suits the inventory: it is kept for reading later, or counted as left
// out by where it is.
func addInventoryFile(report *Report, path string) {
	reason := ""
	switch {
	case truststore.MayBeBundle(path) || truststore.IsRubyGemsCertificate(path):
		reason = leftTrustLists
	case containers.Top(path) != "":
		reason = leftContainers
	default:
		reason = leftOutByFolder(path)
	}
	if reason != "" {
		countLeftOut(report, reason)
		return
	}
	report.inventoryFiles = append(report.inventoryFiles, path)
}

// countLeftOut counts a file left out.
func countLeftOut(report *Report, reason string) {
	if report.inventoryLeftOut == nil {
		report.inventoryLeftOut = map[string]int{}
	}
	report.inventoryLeftOut[reason]++
}

// leftOutByFolder says why a file is left out by the folders it is in, or
// "" if it is not.
func leftOutByFolder(path string) string {
	slashed := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(slashed, "/share/doc/") {
		return leftDocs
	}
	folders := strings.Split(filepath.ToSlash(filepath.Dir(path)), "/")
	for _, folder := range folders {
		if testFolders[strings.ToLower(folder)] {
			return leftTests
		}
	}
	for _, folder := range folders {
		if packageFolders[strings.ToLower(folder)] {
			return leftPackages
		}
	}
	return ""
}

// fileOwner says whose a file is by where it is: "user NAME" in a home
// folder (/home/NAME, /usr/home/NAME on FreeBSD, /Users/NAME on macOS,
// C:\Users\NAME on Windows, /root), otherwise "machine".
func fileOwner(path string) string {
	parts := strings.Split(strings.TrimPrefix(filepath.ToSlash(path), "/"), "/")
	user := ""
	switch {
	case runtime.GOOS == "windows" || (len(parts) > 0 && strings.HasSuffix(parts[0], ":")):
		if len(parts) >= 3 && strings.EqualFold(parts[1], "Users") {
			user = parts[2]
		}
	case len(parts) >= 3 && parts[0] == "home":
		user = parts[1]
	case len(parts) >= 4 && parts[0] == "usr" && parts[1] == "home":
		user = parts[2]
	case len(parts) >= 3 && parts[0] == "Users":
		user = parts[1]
	case len(parts) >= 2 && parts[0] == "root":
		user = "root"
	}
	switch strings.ToLower(user) {
	case "", "public", "default", "shared", "all users":
		return "machine"
	}
	return "user " + user
}

// collectCertificateFiles reads the files the disk search kept, now that
// the trust stores and the machine's certificates are known.
func collectCertificateFiles(report *Report, root string, trusted *truststore.Result, now time.Time) {
	known := knownCertificates(report, trusted) // fingerprint: why it is left out
	// The machine's certificates' key files (on Linux and FreeBSD the
	// provider is the key file's path): shown with them already.
	machineKeys := map[string]bool{}
	for _, c := range report.Certificates {
		if c.Container == "" && c.KeyLocation == certificates.KeyFile {
			machineKeys[c.KeyProvider] = true
		}
	}

	paths := append([]string{}, report.inventoryFiles...)
	sort.Strings(paths)
	pairs := keyPairs(paths)

	for _, path := range paths {
		full := inRoot(root, path)
		owner := fileOwner(path)

		// A key: by its name, or a .pem or .der that turns out to be one.
		var key *keyfiles.Key
		if keyfiles.MayBeKey(path) || !certificates.IsKeystore(path) {
			var described keyfiles.Key
			var err error
			if keyfiles.MayBeKey(path) {
				described, err = keyfiles.Describe(full)
			} else {
				described, err = keyfiles.Read(full)
			}
			switch {
			case err == nil:
				key = &described
			case errors.Is(err, os.ErrPermission):
				countLeftOut(report, leftUnreadable)
				continue
			case keyfiles.MayBeKey(path):
				continue // not a key in a known form
			}
		}
		if key != nil && (pairs.keyHasCertificate[path] || machineKeys[path]) {
			continue // shown with its certificate
		}
		// A key alone in its file is listed as a key. Only a .pem (or
		// .crt...) whose key is PEM text may have certificates after it.
		if key != nil && (keyfiles.MayBeKey(path) || !key.PEM) {
			report.KeyFiles = append(report.KeyFiles, keyFileFrom(path, owner, *key))
			continue
		}

		file, err := certificates.ReadDiskFile(full)
		if key != nil && (err != nil || len(file.Certificates) == 0) && !file.Bundle {
			// No certificate after the key.
			report.KeyFiles = append(report.KeyFiles, keyFileFrom(path, owner, *key))
			continue
		}
		switch {
		case errors.Is(err, os.ErrPermission):
			countLeftOut(report, leftUnreadable)
			continue
		case err != nil:
			continue // no certificate in it
		case file.Bundle:
			countLeftOut(report, leftBundles)
			continue
		case file.Encrypted:
			report.CertificateFiles = append(report.CertificateFiles, CertificateFile{
				Path: path, Owner: owner, Format: file.Format,
				NotRead:    "its certificates are encrypted with a password, which is not guessed",
				PrivateKey: keystoreKeys(file.PrivateKeys)})
			continue
		}

		keyText := ""
		switch {
		case file.PrivateKeys > 0 && certificates.IsKeystore(path):
			keyText = keystoreKeys(file.PrivateKeys)
		case file.PrivateKeys > 0:
			keyText = "in the same file"
		case pairs.certificateKey[path] != "":
			keyText = "key file next to it: " + filepath.Base(pairs.certificateKey[path])
		}
		listed, reasons := 0, map[string]bool{}
		for _, c := range file.Certificates {
			fingerprint := truststore.Fingerprint(c)
			if why := known[fingerprint]; why != "" {
				reasons[why] = true
				continue
			}
			report.CertificateFiles = append(report.CertificateFiles, certificateFileFrom(path, owner, file.Format, c, keyText, now))
			listed++
		}
		if listed == 0 { // every one is listed elsewhere
			switch {
			case reasons[leftMachine]:
				countLeftOut(report, leftMachine)
			case reasons[leftTrusted]:
				countLeftOut(report, leftTrusted)
			default:
				countLeftOut(report, leftRefused)
			}
		}
	}

	for _, reason := range leftOutOrder {
		if count := report.inventoryLeftOut[reason]; count > 0 {
			report.FilesLeftOut = append(report.FilesLeftOut, FilesLeftOut{Reason: reason, Files: count})
		}
	}
}

// keystoreKeys says how many private keys a keystore holds.
func keystoreKeys(count int) string {
	switch count {
	case 0:
		return ""
	case 1:
		return "in the keystore"
	}
	return "in the keystore (" + strconv.Itoa(count) + " keys)"
}

// certificateFileFrom describes one certificate found in a file.
func certificateFileFrom(path, owner, format string, c *x509.Certificate, keyText string, now time.Time) CertificateFile {
	key := tlsscan.DescribePublicKey(c)
	return CertificateFile{
		Path: path, Owner: owner, Format: format,
		Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, Expired: now.After(c.NotAfter),
		SelfSigned: isSelfSigned(c), CA: c.IsCA,
		SHA256Fingerprint: truststore.Fingerprint(c), SerialNumber: c.SerialNumber.Text(16),
		PublicKey: &key, SignatureAlgorithm: tlsscan.SignatureAlgorithmName(c),
		PrivateKey: keyText,
	}
}

// keyFileFrom turns a described key into a report entry. The .pub file it
// was described from is named as on the machine (path is).
func keyFileFrom(path, owner string, key keyfiles.Key) KeyFile {
	from := ""
	if key.From != "" {
		from = path + ".pub"
	}
	return KeyFile{
		Path: path, Owner: owner, Format: key.Format,
		Algorithm: key.Algorithm, Bits: key.Bits, Curve: key.Curve,
		SSHType: key.SSHType, SHA256Fingerprint: key.SHA256Fingerprint,
		Encrypted: key.Encrypted, DescribedFrom: from,
	}
}

// filePairs says which key files have a certificate beside them, and
// which key file each certificate has.
type filePairs struct {
	keyHasCertificate map[string]bool
	certificateKey    map[string]string
}

// keyPairs pairs key files with certificate files in the same folder by
// name: server.key and server.crt (or .pem, .cer, .cert), server-key.pem
// and server.pem or server-cert.pem, and Let's Encrypt's privkey.pem with
// cert.pem and fullchain.pem.
func keyPairs(paths []string) filePairs {
	pairs := filePairs{keyHasCertificate: map[string]bool{}, certificateKey: map[string]string{}}
	certificatesByName := map[string][]string{} // folder and name without endings: the certificates
	for _, path := range paths {
		if certificates.MayBeCertificateFile(path) && !certificates.IsKeystore(path) {
			for _, name := range certificateNames(path) {
				certificatesByName[name] = append(certificatesByName[name], path)
			}
		}
	}
	for _, path := range paths {
		name, isKey := keyName(path)
		if !isKey {
			continue
		}
		for _, certificate := range certificatesByName[name] {
			if certificate == path {
				continue
			}
			pairs.keyHasCertificate[path] = true
			if pairs.certificateKey[certificate] == "" {
				pairs.certificateKey[certificate] = path
			}
		}
	}
	return pairs
}

// certificateNames gives the names a certificate file pairs by: its folder
// and name without the ending, also without "-cert" or "_cert";
// fullchain.pem and cert.pem pair as "privkey".
func certificateNames(path string) []string {
	folder, base := filepath.Dir(path), strings.ToLower(filepath.Base(path))
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	names := []string{folder + "|" + stem}
	for _, suffix := range []string{"-cert", "_cert", "-crt", ".crt"} {
		if trimmed, ok := strings.CutSuffix(stem, suffix); ok {
			names = append(names, folder+"|"+trimmed)
		}
	}
	if stem == "cert" || stem == "fullchain" {
		names = append(names, folder+"|privkey")
	}
	return names
}

// keyName gives the name a key file pairs by (see certificateNames), and
// whether the file is named like a key: a key ending (.key, .p8...), or
// "-key", "_key" or "privkey" in a .pem's name.
func keyName(path string) (string, bool) {
	folder, base := filepath.Dir(path), strings.ToLower(filepath.Base(path))
	extension := filepath.Ext(base)
	stem := strings.TrimSuffix(base, extension)
	if keyfiles.MayBeKey(path) {
		return folder + "|" + stem, true
	}
	if extension != ".pem" {
		return "", false
	}
	for _, suffix := range []string{"-key", "_key", ".key"} {
		if trimmed, ok := strings.CutSuffix(stem, suffix); ok {
			return folder + "|" + trimmed, true
		}
	}
	if stem == "privkey" {
		return folder + "|privkey", true
	}
	return "", false
}
