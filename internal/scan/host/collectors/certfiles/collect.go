// Package certfiles reads the certificates and private keys found in files by
// the disk search, and those in the machine's other Windows stores.
package certfiles

// Reading the certificates and private keys found in files by the disk
// search, and the certificates in the machine's other Windows stores: an
// inventory of what is on disk, beyond the certificates the machine
// presents (package machinecerts). Decided with the user, 2026-12-13:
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
//   - Every store of the machine that no other part of the report reads
//     (Intermediate Certification Authorities, Trusted Publishers, Trusted
//     People, enrollment requests, group policy's EFS and BitLocker
//     recovery agents, services' own stores) is listed the same way, on
//     Windows. Users' stores are not read.
//   - None of this changes the machine's Certificates answer, which is
//     about what the machine presents.

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/machinecerts"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/scan/host/keyfiles"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/crash"
)

// Collector reads the certificate and key files, and the machine's other
// Windows stores. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Searcher   = Collector{}
)

// The topics the disk search notes under (subject.Found): the files that may
// be certificates or keys, and, for each reason a file is left out, the
// files left out for it (only their number is used).
const (
	FileTopic    subject.Topic = "inventory-file"
	leftOutTopic subject.Topic = "inventory-left-out: "
)

// Collect reads what the disk search noted, now that the trust stores
// (their pool is in the workspace) and the machine's certificates are known,
// then the machine's other Windows stores.
func (Collector) Collect(report *hostreport.Report, root string, work *subject.Workspace) {
	trusted := truststore.Pool(work)
	collectCertificateFiles(report, work, root, trusted, report.ScanStarted)
	collectStoreCertificates(report, trusted, report.ScanStarted)
}

// leftOut counts the files left out, by why.
type leftOut map[string]int

// leftOutSoFar gives the counts the disk search made while it walked.
func leftOutSoFar(work *subject.Workspace) leftOut {
	counts := leftOut{}
	for _, reason := range leftOutOrder {
		counts[reason] = len(work.Notes(leftOutTopic + subject.Topic(reason)))
	}
	return counts
}

// add counts a file left out.
func (l leftOut) add(reason string) { l[reason]++ }

// inRoot gives where a system path is found: the path itself, or under the
// folder a scan of a copy of the file system reads.
func inRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return filepath.Join(root, path)
}

// Why files are left out, in the order the report lists them.
const (
	leftTrustLists = "CA lists, read with the trust stores"
	leftBundles    = "CA bundles (more than 20 certificates)"
	leftTrusted    = "copies of certificates in the trust stores"
	leftOtherUses  = "root certificates that the system trusts for other uses than TLS, such as e-mail"
	leftMachine    = "the machine's own certificates, listed with them"
	leftRefused    = "CAs refused on purpose, counted with the trust stores"
	leftDocs       = "in documentation folders"
	leftTests      = "in test and example folders"
	leftPackages   = "in language package folders (node_modules, site-packages, vendor...)"
	leftContainers = "inside container images"
	leftUnreadable = "could not be read (run as administrator, root)"
)

var leftOutOrder = []string{leftTrustLists, leftBundles, leftTrusted, leftOtherUses, leftMachine, leftRefused, leftDocs, leftTests,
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

// systemFolders are SUSE's, where update-ca-certificates writes each root certificate that
// the system trusts to a file of its own. Those that are for TLS are in the trust store
// too. A root that an administrator adds is in another folder first, and is listed there.
var systemFolders = []string{"/var/lib/ca-certificates/openssl/", "/var/lib/ca-certificates/pem/"}

// inSystemFolders says whether a file is in one of them.
func inSystemFolders(path string) bool {
	return slices.ContainsFunc(systemFolders, func(folder string) bool { return strings.HasPrefix(filepath.ToSlash(path), folder) })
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

// collectCertificateFiles reads the files the disk search kept (noted under
// FileTopic), now that the trust stores and the machine's certificates are
// known.
func collectCertificateFiles(report *hostreport.Report, work *subject.Workspace, root string, trusted *truststore.Result, now time.Time) {
	left := leftOutSoFar(work)
	known := knownCertificates(report, trusted) // fingerprint: why it is left out
	// The machine's certificates' key files (on Linux and FreeBSD the
	// provider is the key file's path): shown with them already.
	machineKeys := map[string]bool{}
	for _, c := range report.Certificates {
		if c.Container == "" && c.KeyLocation == certificates.KeyFile {
			machineKeys[c.KeyProvider] = true
		}
	}

	paths := append([]string{}, work.Notes(FileTopic)...)
	sort.Strings(paths)
	pairs := keyPairs(paths)

	readEach(report, paths, func(path string) {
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
				left.add(leftUnreadable)
				return
			case keyfiles.MayBeKey(path):
				return // not a key in a known form
			}
		}
		if key != nil && (pairs.keyHasCertificate[path] || machineKeys[path]) {
			return // shown with its certificate
		}
		// A key alone in its file is listed as a key. Only a .pem (or
		// .crt...) whose key is PEM text may have certificates after it.
		// A .key may have them before it, already read (see keyfiles.Key).
		before := key != nil && key.Before != ""
		if key != nil && !before && (keyfiles.MayBeKey(path) || !key.PEM) {
			report.KeyFiles = append(report.KeyFiles, keyFileFrom(path, owner, *key))
			return
		}

		var file certificates.DiskFile
		var err error
		if before {
			file, err = certificates.ReadPEMText(key.Before)
			file.PrivateKeys = 1
		} else {
			file, err = certificates.ReadDiskFile(full)
		}
		if key != nil && (err != nil || len(file.Certificates) == 0 && file.Unread == "") && !file.Bundle {
			// No certificate after the key.
			report.KeyFiles = append(report.KeyFiles, keyFileFrom(path, owner, *key))
			return
		}
		switch {
		case errors.Is(err, os.ErrPermission):
			left.add(leftUnreadable)
			return
		case err != nil:
			return // no certificate in it
		case file.Bundle:
			left.add(leftBundles)
			return
		case file.Encrypted:
			report.CertificateFiles = append(report.CertificateFiles, certreport.CertificateFile{
				Path: path, Owner: owner, Format: file.Format,
				NotRead:    "its certificates are encrypted with a password, which is not guessed",
				PrivateKey: keystoreKeys(file.PrivateKeys)})
			return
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
		if file.Unread != "" {
			report.CertificateFiles = append(report.CertificateFiles, certreport.CertificateFile{
				Path: path, Owner: owner, Format: file.Format, NotRead: file.Unread, PrivateKey: keyText})
			listed++
		}
		for _, c := range file.Certificates {
			fingerprint := certread.Fingerprint(c)
			if why := known[fingerprint]; why != "" {
				reasons[why] = true
				continue
			}
			if inSystemFolders(path) {
				reasons[leftOtherUses] = true
				continue
			}
			report.CertificateFiles = append(report.CertificateFiles, certificateFileFrom(path, owner, file.Format, c, keyText, now))
			listed++
		}
		if listed == 0 { // every one is listed elsewhere
			switch {
			case reasons[leftMachine]:
				left.add(leftMachine)
			case reasons[leftTrusted]:
				left.add(leftTrusted)
			case reasons[leftOtherUses]:
				left.add(leftOtherUses)
			default:
				left.add(leftRefused)
			}
		}
	})

	for _, reason := range leftOutOrder {
		if count := left[reason]; count > 0 {
			report.FilesLeftOut = append(report.FilesLeftOut, certreport.FilesLeftOut{Reason: reason, Files: count})
		}
	}
}

// readEach reads each file on its own: a fault in reading one (a panic)
// makes it a problem in the report, and the others are still read, so that
// one planted file cannot hide them.
func readEach(report *hostreport.Report, paths []string, read func(path string)) {
	for _, path := range paths {
		if err := crash.Catch(func() { read(path) }); err != nil {
			report.Problems = append(report.Problems, "could not read "+path+": "+err.Error())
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
func certificateFileFrom(path, owner, format string, c *x509.Certificate, keyText string, now time.Time) certreport.CertificateFile {
	key := certinfo.DescribePublicKey(c)
	return certreport.CertificateFile{
		Path: path, Owner: owner, Format: format,
		Subject: certinfo.DistinguishedName(c.Subject), Issuer: certinfo.DistinguishedName(c.Issuer),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, Expired: now.After(c.NotAfter),
		SelfSigned: machinecerts.IsSelfSigned(c), CA: c.IsCA,
		SHA256Fingerprint: certread.Fingerprint(c), SerialNumber: c.SerialNumber.Text(16),
		PublicKey: &key, SignatureAlgorithm: certinfo.SignatureAlgorithmName(c),
		PrivateKey: keyText,
	}
}

// keyFileFrom turns a described key into a report entry. The .pub file it
// was described from is named as on the machine (path is).
func keyFileFrom(path, owner string, key keyfiles.Key) certreport.KeyFile {
	from := ""
	if key.From != "" {
		from = path + ".pub"
	}
	return certreport.KeyFile{
		Path: path, Owner: owner, Format: key.Format,
		Algorithm: key.Algorithm, Bits: scalar.Bits(key.Bits), Curve: key.Curve,
		SSHType: key.SSHType, SHA256Fingerprint: key.SHA256Fingerprint,
		Encrypted: scalar.ParseTri(key.Encrypted), DescribedFrom: from,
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

// collectStoreCertificates reads the machine's other certificate stores
// (Windows only), leaving out what the report already lists: copies of
// certificates in the trust stores, and the machine's own certificates.
func collectStoreCertificates(report *hostreport.Report, trusted *truststore.Result, now time.Time) {
	if runtime.GOOS != "windows" {
		return
	}
	found, problems := certificates.ReadOtherSystemStores()
	addStoreCertificates(report, found, trusted, now)
	report.Problems = append(report.Problems, problems...)
}

// addStoreCertificates turns what was read into report entries.
func addStoreCertificates(report *hostreport.Report, found []certificates.StoreCertificate, trusted *truststore.Result, now time.Time) {
	known := knownCertificates(report, trusted)
	left := map[string]int{}
	for _, s := range found {
		if s.NotRead != "" {
			report.StoreCertificates = append(report.StoreCertificates, certreport.CertificateFile{
				Path: s.Store, Owner: "machine", Format: "Windows certificate store", Store: s.Name, NotRead: s.NotRead})
			continue
		}
		if why := known[certread.Fingerprint(s.Certificate)]; why != "" {
			left[why]++
			continue
		}
		keyText := ""
		if s.Key != certificates.KeyNone {
			keyText = s.Key
			if s.Provider != "" {
				keyText += " (" + s.Provider + ")"
			}
		}
		entry := certificateFileFrom(s.Store, "machine", "Windows certificate store", s.Certificate, keyText, now)
		entry.Store = s.Name
		entry.FriendlyName = s.FriendlyName
		report.StoreCertificates = append(report.StoreCertificates, entry)
	}
	for _, reason := range []string{leftTrusted, leftMachine, leftRefused} {
		if left[reason] > 0 {
			report.StoreCertificatesLeftOut = append(report.StoreCertificatesLeftOut, certreport.StoreLeftOut{Reason: reason, Certificates: left[reason]})
		}
	}
}

// knownCertificates gives the certificates the report lists elsewhere, by
// SHA-256 fingerprint, each with why it is left out of the inventory.
func knownCertificates(report *hostreport.Report, trusted *truststore.Result) map[string]string {
	known := map[string]string{}
	if trusted != nil {
		// Refused CAs first, so that a CA both refused and still in a
		// trust store is counted with the trust store.
		for fingerprint := range trusted.RefusedCAs {
			known[fingerprint] = leftRefused
		}
		for _, store := range trusted.Stores {
			for _, c := range store.Certificates {
				known[certread.Fingerprint(c)] = leftTrusted
			}
		}
	}
	for _, c := range report.Certificates {
		known[c.SHA256Fingerprint] = leftMachine
	}
	return known
}
