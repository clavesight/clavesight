// Package truststore reads the machine's trust stores: the lists of
// certificate authorities (CAs) its TLS libraries trust.
//
// This file covers the stores on Linux and FreeBSD, which are plain PEM
// files and folders:
//
//   - the system's own store, one per distribution family (systemStores);
//   - each OpenSSL's default CA file (cert.pem) and folder (certs/) under
//     its OPENSSLDIR, which are often the system store under another name,
//     but are sometimes a vendor's own, older list;
//   - the folders where an administrator adds private CAs (localFolders),
//     and the lists of CAs refused on purpose (refusedFolders and
//     Debian's /etc/ca-certificates.conf).
//
// It only reads files: nothing is run, and nothing is judged. The host
// scan (package hostscan) turns the certificates into report entries and
// the security policy classifies them.
package truststore

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/util/wording"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// Kinds of store.
const (
	KindSystem      = hostreport.TrustStoreSystem // the system's own store
	KindOpenSSLFile = "OpenSSL CA file"           // an OpenSSL's OPENSSLDIR/cert.pem
	KindOpenSSLDir  = "OpenSSL CA folder"         // an OpenSSL's OPENSSLDIR/certs/

	// KindApplicationBundle is a list of CAs that a program or package
	// carries for itself, such as Python's certifi: found by the disk
	// search, so it may be one the program does not use, or one that
	// differs from the system's list.
	KindApplicationBundle = "application CA bundle"
)

// bundleNames are the file names (lower case) under which programs keep a
// bundle of CA certificates. Other names are not looked at.
var bundleNames = map[string]bool{
	"cacert.pem": true, "ca-bundle.crt": true, "ca-bundle.pem": true,
	"ca-certificates.crt": true, "tls-ca-bundle.pem": true, "cabundle.pem": true,
	// cert.pem is the system's name on FreeBSD, macOS and Alpine, and many
	// programs copy it; roots.pem is gRPC's (and Go programs that embed a
	// list); curl-ca-bundle.crt is curl's on Windows.
	"cert.pem": true, "roots.pem": true, "curl-ca-bundle.crt": true,
}

// minBundle is how many certificates a file needs to count as a bundle.
// One or two are a private CA's own certificate, which is not a list of
// trusted CAs.
const minBundle = 3

// MayBeBundle says whether a file's name is one that CA bundles use, so
// the disk search knows which files to read.
func MayBeBundle(path string) bool {
	return bundleNames[strings.ToLower(filepath.Base(filepath.ToSlash(path)))]
}

// AddBundles reads the CA bundles found by the disk search, adding each as
// a store of its own (or, if its certificates are exactly those of a store
// already read, such as the system's, as another name for it).
func (r *Result) AddBundles(root string, paths []string) {
	for _, path := range paths {
		certificates, ok := r.readFile(root, path)
		if !ok || len(certificates) < minBundle {
			continue
		}
		note := "carried by a program or package; the disk search found it, so it may not be the list a program uses"
		switch {
		case strings.Contains(filepath.ToSlash(path), "/certifi/"):
			note = "Python's certifi package: used by requests, pip and other Python programs, instead of the system's list"
		case strings.EqualFold(filepath.Base(path), "roots.pem") && strings.Contains(filepath.ToSlash(path), "/grpc"):
			note = "gRPC's own list of roots: used by gRPC clients that are not given another"
		}
		r.addStore(Store{Kind: KindApplicationBundle, Path: path, Note: note, Certificates: certificates})
	}
}

// AddNodeLists reads the list of root certificates built into each Node.js
// program (node_root_certs.h is compiled in as PEM text, so the certificates
// can be read straight out of the file; node's tls.rootCertificates is the
// same list). Node.js uses it instead of the system's list, unless it is
// started with --use-system-ca or --use-openssl-ca, and NODE_EXTRA_CA_CERTS
// adds to it.
func (r *Result) AddNodeLists(root string, paths []string) {
	for _, path := range paths {
		data, err := regularfile.Read(filepath.Join(root, path))
		if err != nil {
			continue // not there, or not an ordinary file
		}
		certificates := unique(parseEmbeddedCertificates(data))
		if len(certificates) < minBundle {
			continue
		}
		r.addStore(Store{Kind: KindApplicationBundle, Path: path, Certificates: certificates,
			Note: "built into Node.js (tls.rootCertificates): used by Node.js programs instead of the system's list, " +
				"unless started with --use-system-ca or --use-openssl-ca; NODE_EXTRA_CA_CERTS adds to it"})
	}
}

// AddGoLists reads the fallback list of root certificates built into Go
// programs that import golang.org/x/crypto/x509roots/fallback. A Go program
// uses it only when the machine has no root certificates of its own (the
// system store is tried first), so it matters on minimal containers and
// images more than on a normal machine.
func (r *Result) AddGoLists(root string, paths []string) {
	r.addEmbeddedLists(root, paths, "built into this Go program (x509roots/fallback): used only when the machine has no root "+
		"certificates of its own; it also marks some roots as not trusted after a date, which is not read here")
}

// AddChromiumLists reads the list of root certificates built into Chromium
// and the programs made from it (Chrome, Edge, Electron applications such as
// VS Code). Chromium checks HTTPS certificates against it by default, in
// some versions together with the system's list. It is a block of DER
// certificates, and holds intermediate CA certificates besides the roots.
func (r *Result) AddChromiumLists(root string, paths []string) {
	r.addEmbeddedLists(root, paths, "built into this Chromium-based program (the Chrome Root Store): used for HTTPS by default, "+
		"in some versions together with the system's list; it also holds some intermediate CA certificates")
}

// addEmbeddedLists reads the DER certificates from each program file.
func (r *Result) addEmbeddedLists(root string, paths []string, note string) {
	for _, path := range paths {
		data, err := regularfile.Read(filepath.Join(root, path))
		if err != nil {
			continue
		}
		certificates := unique(parseEmbeddedDER(data))
		if len(certificates) < minBundle {
			continue
		}
		r.addStore(Store{Kind: KindApplicationBundle, Path: path, Certificates: certificates, Note: note})
	}
}

// maxPadding is the most bytes between two certificates of a list built into
// a program: the compiler pads each array to its own boundary.
const maxPadding = 16

// parseEmbeddedDER finds runs of DER certificates that follow each other
// with at most maxPadding bytes between, such as the lists in Go and Chromium
// programs. A certificate is a DER SEQUENCE: the bytes 0x30 0x82 and a
// two-byte length (certificates over 255 bytes, which every root is). At
// each such place the next certificate is tried; a run of at least minBundle
// is kept, and a lone one (an example, or a copy kept for another reason) is
// not.
func parseEmbeddedDER(data []byte) []*x509.Certificate {
	found := []*x509.Certificate{}
	start := []byte{0x30, 0x82}
	for {
		at := bytes.Index(data, start)
		if at < 0 {
			return found
		}
		data = data[at:]
		run := []*x509.Certificate{}
		length := 0
		for length < len(data) {
			rest := data[length:]
			// Skip padding to the next certificate, if one starts soon.
			skip := 0
			for skip <= maxPadding && skip+4 < len(rest) && !(rest[skip] == 0x30 && rest[skip+1] == 0x82) {
				skip++
			}
			if skip > maxPadding || skip+4 >= len(rest) || (len(run) == 0 && skip != 0) {
				break
			}
			rest = rest[skip:]
			size := 4 + int(rest[2])<<8 + int(rest[3])
			if size > len(rest) {
				break
			}
			certificate, err := x509.ParseCertificate(rest[:size])
			if err != nil {
				break
			}
			run = append(run, certificate)
			length += skip + size
		}
		if len(run) >= minBundle {
			found = append(found, run...)
			data = data[length:]
		} else {
			data = data[1:] // not a run here: look further on
		}
	}
}

// IsRubyGemsCertificate says whether a path is a certificate of RubyGems'
// own list: a ".pem" file under ".../rubygems/ssl_certs/", directly or in a
// folder named for a host (rubygems.org/GlobalSignRootCA.pem).
func IsRubyGemsCertificate(path string) bool {
	path = strings.ToLower(filepath.ToSlash(path))
	return strings.HasSuffix(path, ".pem") && strings.Contains(path, "/rubygems/ssl_certs/")
}

// AddRubyGems reads the certificates RubyGems keeps for its own servers
// (rubygems.org and index.rubygems.org), which it trusts besides the system's
// list when it downloads a gem. They are single files in one folder per host
// under rubygems/ssl_certs; all those of one ssl_certs folder are listed as
// one store.
func (r *Result) AddRubyGems(root string, paths []string) {
	byFolder := map[string][]*x509.Certificate{}
	folders := []string{}
	for _, path := range paths {
		certificates, ok := r.readFile(root, path)
		if !ok {
			continue
		}
		slashed := filepath.ToSlash(path)
		folder := slashed[:strings.Index(strings.ToLower(slashed), "/ssl_certs/")+len("/ssl_certs")]
		if byFolder[folder] == nil {
			folders = append(folders, folder)
		}
		byFolder[folder] = append(byFolder[folder], certificates...)
	}
	for _, folder := range folders {
		r.addStore(Store{Kind: KindApplicationBundle, Path: folder, Certificates: unique(byFolder[folder]),
			Note: "RubyGems' own certificates for its servers (rubygems.org): trusted by gem and bundler in " +
				"addition to the system's list"})
	}
}

// parseEmbeddedCertificates finds the PEM certificates inside a program file.
// They are separate strings, each starting right after the end of the last
// (a zero byte, not a new line), which pem.Decode will not accept, so each is
// cut out from its BEGIN line to its END line. Anything between that does
// not parse as a certificate (an example in an error message) is left out
// without complaint.
func parseEmbeddedCertificates(data []byte) []*x509.Certificate {
	begin, end := []byte("-----BEGIN CERTIFICATE-----"), []byte("-----END CERTIFICATE-----")
	certificates := []*x509.Certificate{}
	for {
		start := bytes.Index(data, begin)
		if start < 0 {
			return certificates
		}
		data = data[start:]
		stop := bytes.Index(data, end)
		if stop < 0 {
			return certificates
		}
		stop += len(end)
		if block, _ := pem.Decode(data[:stop]); block != nil {
			if certificate, err := parseOne(block.Bytes); err == nil {
				certificates = append(certificates, certificate)
			}
		}
		data = data[stop:]
	}
}

// systemStore is one system store file, and what reads it.
type systemStore struct {
	path string
	note string
}

// systemStores are the system stores of each family; whichever exist are
// read. Several names for the same file (links) end up as one store.
var systemStores = []systemStore{
	{"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
		"Red Hat family: made by update-ca-trust; OpenSSL, GnuTLS and NSS (through p11-kit) all use it"},
	{"/etc/ssl/certs/ca-certificates.crt",
		"Debian, Ubuntu and Alpine: made by update-ca-certificates"},
	{"/var/lib/ca-certificates/ca-bundle.pem",
		"SUSE: made by update-ca-certificates"},
	{"/etc/ssl/cert.pem",
		"FreeBSD: the base system's store, made by certctl (on Linux, usually a link to the system store)"},
	{"/usr/local/share/certs/ca-root-nss.crt",
		"FreeBSD: the ca_root_nss package's list, used by software from packages"},
}

// folder is a folder of certificate files. topOnly means its subfolders
// are not part of it (they are read separately, or are something else);
// skip names files in it that do not belong (a package's own list).
type folder struct {
	path    string
	topOnly bool
	skip    []string
	note    string // for a refused list: what it holds
}

// localFolders are where administrators add CAs of their own ("trust
// anchors"), per family. A root found here is marked "added locally".
var localFolders = []folder{
	{path: "/etc/pki/ca-trust/source/anchors"},        // Red Hat family
	{path: "/etc/pki/ca-trust/source", topOnly: true}, // Red Hat family: files directly in it
	{path: "/usr/local/share/ca-certificates"},        // Debian, Ubuntu, Alpine
	{path: "/etc/pki/trust/anchors"},                  // SUSE
	{path: "/usr/local/share/certs/trusted"},          // FreeBSD 15 (certctl)
	// FreeBSD (certctl): files directly in it, but not the ca_root_nss
	// package's own list, which is kept there too.
	{path: "/usr/local/share/certs", topOnly: true, skip: []string{"ca-root-nss.crt"}},
	{path: "/usr/local/etc/ssl/certs"}, // FreeBSD 14 and older (certctl)
}

// refusedFolders hold CAs refused on purpose ("blocklist"; Red Hat's
// older releases call it "blacklist").
var refusedFolders = []folder{
	{path: "/etc/pki/ca-trust/source/blocklist"},
	{path: "/etc/pki/ca-trust/source/blacklist"},
	{path: "/usr/share/pki/ca-trust-source/blocklist", note: "refused by the distribution"},
	{path: "/usr/share/pki/ca-trust-source/blacklist", note: "refused by the distribution"},
	{path: "/etc/ssl/untrusted", note: "FreeBSD: certctl's copy of every refused CA, the base system's own list and any added"},
	{path: "/usr/local/share/certs/untrusted"}, // FreeBSD 15 (certctl)
	{path: "/usr/local/etc/ssl/untrusted"},     // FreeBSD 14 and older (certctl)
}

// debianConfig lists the distribution's CAs; a line starting with "!"
// refuses one.
const debianConfig = "/etc/ca-certificates.conf"

// Store is one trust store as read.
type Store struct {
	Kind string // KindSystem, KindOpenSSLFile or KindOpenSSLDir
	Path string // the file or folder, as the system names it
	// AlsoAt lists other names with exactly the same certificates
	// (links, or an OpenSSL's cert.pem that is the system store).
	AlsoAt []string
	// Links are the names in AlsoAt that are the same file, reached
	// through a symbolic link (MarkLinks); the others are copies.
	Links []string
	Note  string
	// OpenSSLDirs lists the OPENSSLDIR folders whose default CA file
	// or folder this store is, and JavaHomes the Java installations
	// whose trust store it is (keystore.go).
	OpenSSLDirs []string
	JavaHomes   []string
	// Certificates are those read, each once, in the file's order.
	Certificates []*x509.Certificate
	// Windows holds, for a Windows store, what Windows records about each
	// certificate, by SHA-256 fingerprint (windows.go); nil elsewhere.
	Windows map[string]WindowsDetails
}

// Refused is a list of CAs refused on purpose, and how many it holds.
type Refused struct {
	Path  string
	Count int
	Note  string
}

// Result is everything read.
type Result struct {
	Stores []Store
	// AddedLocally maps the SHA-256 fingerprint of each CA found in a
	// local folder to the file it was found in.
	AddedLocally map[string]string
	Refused      []Refused
	// RefusedCAs maps the SHA-256 fingerprint of each CA found in a
	// refused folder to the file it was found in, so the disk search
	// does not list these CAs again as the machine's own certificates.
	RefusedCAs map[string]string
	// Notes explain the results (Windows: Microsoft's root program list).
	Notes []string
	// Problems are files that could not be read; the reading carries on.
	Problems []string
}

// Read reads the trust stores. root is the folder the system's files are
// under ("/", or a folder of sample files in tests). openSSLDirs are the
// OPENSSLDIR folders of the OpenSSL libraries found.
func Read(root string, openSSLDirs []string) *Result {
	result := &Result{AddedLocally: map[string]string{}, RefusedCAs: map[string]string{}}

	for _, system := range systemStores {
		certificates, ok := result.readFile(root, system.path)
		if ok {
			result.addStore(Store{Kind: KindSystem, Path: system.path, Note: system.note, Certificates: certificates})
		}
	}
	for _, dir := range openSSLDirs {
		file := filepath.ToSlash(filepath.Join(dir, "cert.pem"))
		if certificates, ok := result.readFile(root, file); ok {
			result.addStore(Store{Kind: KindOpenSSLFile, Path: file, OpenSSLDirs: []string{dir}, Certificates: certificates})
		}
		folder := filepath.ToSlash(filepath.Join(dir, "certs"))
		if certificates, ok := result.readHashedFolder(root, folder); ok {
			result.addStore(Store{Kind: KindOpenSSLDir, Path: folder, OpenSSLDirs: []string{dir}, Certificates: certificates})
		}
	}

	for _, local := range localFolders {
		for file, certificates := range result.readFolder(root, local) {
			for _, certificate := range certificates {
				result.AddedLocally[Fingerprint(certificate)] = file
			}
		}
	}
	for _, refused := range refusedFolders {
		count := 0
		for file, certificates := range result.readFolder(root, refused) {
			count += len(certificates)
			for _, certificate := range certificates {
				result.RefusedCAs[Fingerprint(certificate)] = file
			}
		}
		if count > 0 {
			result.Refused = append(result.Refused, Refused{Path: refused.path, Count: count, Note: refused.note})
		}
	}
	if count := countDebianRefused(root); count > 0 {
		result.Refused = append(result.Refused, Refused{Path: debianConfig, Count: count,
			Note: "lines starting with \"!\": mostly CAs the distribution's list once held and has since dropped (the package marks them so), plus any an administrator turned off"})
	}
	return result
}

// MarkLinks finds, for each store, which of its other names (AlsoAt) are
// the same file reached through a symbolic link, rather than a separate
// copy of the same certificates, so the report can say which is which.
// root is where the system's files are, as for Read.
func (r *Result) MarkLinks(root string) {
	for i := range r.Stores {
		store := &r.Stores[i]
		real := realPath(root, store.Path)
		for _, name := range store.AlsoAt {
			if realPath(root, name) == real {
				store.Links = append(store.Links, name)
			}
		}
	}
}

// addStore adds a store, or, if a store with exactly the same
// certificates is already there, adds its name to that one. Stores with
// no certificates are left out.
func (r *Result) addStore(store Store) {
	if len(store.Certificates) == 0 {
		return
	}
	key := contentKey(store.Certificates)
	for i := range r.Stores {
		existing := &r.Stores[i]
		if contentKey(existing.Certificates) != key {
			continue
		}
		for _, name := range append([]string{store.Path}, store.AlsoAt...) {
			if existing.Path != name && !slices.Contains(existing.AlsoAt, name) {
				existing.AlsoAt = append(existing.AlsoAt, name)
			}
		}
		for _, dir := range store.OpenSSLDirs {
			if !slices.Contains(existing.OpenSSLDirs, dir) {
				existing.OpenSSLDirs = append(existing.OpenSSLDirs, dir)
			}
		}
		for _, home := range store.JavaHomes {
			if !slices.Contains(existing.JavaHomes, home) {
				existing.JavaHomes = append(existing.JavaHomes, home)
			}
		}
		return
	}
	r.Stores = append(r.Stores, store)
}

// readFile reads one PEM file. ok is false if it does not exist.
func (r *Result) readFile(root, path string) (certificates []*x509.Certificate, ok bool) {
	data, err := regularfile.Read(filepath.Join(root, path))
	if os.IsNotExist(err) {
		return nil, false
	}
	if err != nil {
		r.Problems = append(r.Problems, "could not read the trust store "+path+": "+err.Error())
		return nil, false
	}
	certificates, bad := parseCertificates(data)
	if bad > 0 {
		r.Problems = append(r.Problems, pluralCertificates(bad)+" in "+path+" could not be read")
	}
	return unique(certificates), true
}

// hashedName is how OpenSSL names the files of a CA folder: the subject
// name's hash and a number ("a94d09e5.0"). OpenSSL looks only for these
// names, so other files in the folder (Debian keeps its bundle and the
// individual .pem files there too) are not part of it.
var hashedName = regexp.MustCompile(`^[0-9a-f]{8}\.[0-9]+$`)

// readHashedFolder reads an OpenSSL CA folder: its hash-named files only.
// ok is false if the folder does not exist or holds none.
func (r *Result) readHashedFolder(root, folder string) (certificates []*x509.Certificate, ok bool) {
	entries, err := os.ReadDir(filepath.Join(root, folder))
	if err != nil {
		return nil, false
	}
	for _, entry := range entries {
		if !hashedName.MatchString(entry.Name()) {
			continue
		}
		data, err := regularfile.Read(filepath.Join(root, folder, entry.Name()))
		if err != nil {
			continue // a broken link, say: OpenSSL cannot use it either
		}
		found, _ := parseCertificates(data)
		certificates = append(certificates, found...)
	}
	if len(certificates) == 0 {
		return nil, false
	}
	return unique(certificates), true
}

// readFolder reads every file in a folder (and its subfolders, unless
// topOnly), each as PEM or DER, except those it skips, and returns the
// certificates by file. A folder that does not exist gives nothing.
func (r *Result) readFolder(root string, f folder) map[string][]*x509.Certificate {
	found := map[string][]*x509.Certificate{}
	base := filepath.Join(root, f.path)
	_ = filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil // missing or unreadable: nothing to add
		}
		if entry.IsDir() {
			if f.topOnly && path != base {
				return filepath.SkipDir
			}
			return nil
		}
		if slices.Contains(f.skip, entry.Name()) {
			return nil
		}
		data, err := regularfile.Read(path)
		if err != nil {
			return nil
		}
		certificates, _ := parseCertificates(data)
		if len(certificates) > 0 {
			relative, _ := filepath.Rel(root, path)
			found["/"+filepath.ToSlash(relative)] = certificates
		}
		return nil
	})
	return found
}

// parseCertificates reads every certificate in PEM text, or one DER
// certificate. bad counts the PEM certificate blocks that could not be
// read. Red Hat's "TRUSTED CERTIFICATE" blocks are a certificate followed
// by trust settings; the certificate is read and the settings ignored.
func parseCertificates(data []byte) (certificates []*x509.Certificate, bad int) {
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if certificate, err := parseOne(data); err == nil {
			return []*x509.Certificate{certificate}, 0
		}
		return nil, 0 // not a certificate file at all
	}
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return certificates, bad
		}
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		certificate, err := parseOne(block.Bytes)
		if err != nil {
			bad++
			continue
		}
		certificates = append(certificates, certificate)
	}
}

// parseOne reads one DER certificate, ignoring anything after it (the
// trust settings of a "TRUSTED CERTIFICATE").
func parseOne(der []byte) (*x509.Certificate, error) {
	var first asn1.RawValue
	if _, err := asn1.Unmarshal(der, &first); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(first.FullBytes)
}

// countDebianRefused counts the CAs refused in Debian's
// /etc/ca-certificates.conf (lines starting with "!").
func countDebianRefused(root string) int {
	path := filepath.Join(root, debianConfig)
	if regularfile.Check(path) != nil {
		return 0
	}
	file, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer file.Close()
	count := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if strings.HasPrefix(strings.TrimSpace(scanner.Text()), "!") {
			count++
		}
	}
	return count // a read error part-way only means fewer counted
}

// Fingerprint is a certificate's SHA-256 fingerprint in lower-case hex,
// as the network scan gives it.
func Fingerprint(certificate *x509.Certificate) string {
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// IsSelfSigned says whether a certificate names itself as its issuer, as
// a root does.
func IsSelfSigned(certificate *x509.Certificate) bool {
	return bytes.Equal(certificate.RawSubject, certificate.RawIssuer)
}

// unique keeps the first of each certificate.
func unique(certificates []*x509.Certificate) []*x509.Certificate {
	seen := map[string]bool{}
	result := []*x509.Certificate{}
	for _, certificate := range certificates {
		fingerprint := Fingerprint(certificate)
		if !seen[fingerprint] {
			seen[fingerprint] = true
			result = append(result, certificate)
		}
	}
	return result
}

// contentKey identifies a set of certificates, whatever their order.
func contentKey(certificates []*x509.Certificate) string {
	fingerprints := []string{}
	for _, certificate := range certificates {
		fingerprints = append(fingerprints, Fingerprint(certificate))
	}
	sort.Strings(fingerprints)
	return strings.Join(fingerprints, ",")
}

// pluralCertificates says "1 certificate" or "3 certificates".
func pluralCertificates(count int) string {
	return wording.Count(count, "certificate")
}
