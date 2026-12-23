// Package libfiles finds cryptographic library files on this machine and
// reads their versions from the files themselves, without loading or
// running them.
//
// A library is recognised by its file name first (libcrypto.so.*), and only
// then is its version read, with a pattern that belongs to that library.
// The order matters: other libraries contain the same text. libssh, for
// example, contains "OpenSSL 1.1.1k" because it was built against OpenSSL,
// so searching every file for "OpenSSL x.y.z" would mistake libssh for
// OpenSSL.
//
// This file is the table of libraries: names, file names, and the texts that
// give a version or show an algorithm. What each version can do is in package
// catalogue.
package libfiles

import (
	"bytes"
	"regexp"
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
)

// libraryInfo describes one library: how to recognise its file and how to
// read its version.
type libraryInfo struct {
	// Name is the library's usual name, as shown in reports.
	Name string

	// Files are patterns for the library's file name, for example
	// "libcrypto.so.*". Only the main library is listed (libcrypto, not
	// libssl, which is part of the same OpenSSL), so each installed copy
	// is reported once.
	Files []string

	// Version finds the version in the file's contents: the first
	// bracketed part of the pattern is the version. nil means the library
	// has no version text, and its version comes from the package that
	// installed it.
	Version *regexp.Regexp

	// RequireVersion means the file is only this library if Version
	// matches. LibreSSL and OpenSSL share the file name libcrypto, so the
	// LibreSSL entry comes first and needs its own version text.
	RequireVersion bool
}

// openSSLFiles are the names of OpenSSL's (and LibreSSL's) libcrypto: on
// Linux and FreeBSD libcrypto.so.3; on Windows libcrypto-3-x64.dll,
// libcrypto-1_1-x64.dll, or libeay32.dll for OpenSSL 1.0 and older; on
// macOS libcrypto.3.dylib. The Windows and macOS names are only met by the
// disk search (copies bundled with programs).
//
// "libcrypto-*.so*" is the altered name Python packages give the copy they
// ship (psycopg2_binary.libs/libcrypto-fb8d5b21.so.3).
var openSSLFiles = []string{"libcrypto.so.*", "libcrypto.so", "libcrypto-*.so*", "libcrypto-*.dll", "libcrypto.dll", "libeay32.dll", "libcrypto.*.dylib", "libcrypto.dylib"}

// libraries is the table, in the order entries are tried. Each version
// pattern was checked against real files (Red Hat UBI 8, 9 and 10 images,
// December 2026), except where marked.
var libraries = []libraryInfo{
	// AWS-LC (Amazon's library, from BoringSSL) can be installed under
	// OpenSSL's file names, and says "AWS-LC 5.14.0". Checked on Alpine's.
	{Name: "AWS-LC", Files: openSSLFiles,
		Version: regexp.MustCompile(`\x00AWS-LC (\d+\.\d+\.\d+)\x00`), RequireVersion: true},

	// LibreSSL (OpenBSD's fork of OpenSSL): its libcrypto says "LibreSSL
	// 4.4.1". Checked on Alpine's libcrypto.so.57.
	{Name: "LibreSSL", Files: openSSLFiles,
		Version: regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`), RequireVersion: true},

	// BoringSSL built as a shared library has the name alone where OpenSSL
	// has its version, and no version (the empty brackets). Read in its
	// source; no distribution tried ships one.
	{Name: "BoringSSL", Files: openSSLFiles,
		Version: regexp.MustCompile(`\x00BoringSSL()\x00`), RequireVersion: true},

	// OpenSSL: "OpenSSL 3.5.9 29 Sep 2026", or on RHEL 8
	// "OpenSSL 1.1.1k  FIPS 25 Mar 2021".
	// The releases that only paying customers get have two letters
	// ("1.0.2zk").
	{Name: "OpenSSL", Files: openSSLFiles,
		Version: regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})`)},

	// GnuTLS: "GnuTLS 3.8.10".
	{Name: "GnuTLS", Files: []string{"libgnutls.so.*", "libgnutls-*.dll", "libgnutls.*.dylib", "libgnutls-*.so*"},
		Version: regexp.MustCompile(`GnuTLS (\d+\.\d+\.\d+)`)},

	// NSS (Mozilla's library, used by Firefox and some Red Hat tools).
	// Two ways of finding the version, the first that matches counting:
	//   - "Version: NSS 3.110" or, in a patch release, "Version: NSS
	//     3.125.1" (both libnss3.so on Debian 13: the system's and Firefox
	//     ESR's own copy, which has no package of its own to give it);
	//   - Firefox's nss3.dll (Windows) holds the version alone between two
	//     NUL bytes ("3.134"); the sqlite version inside it has three
	//     parts, so it does not match.
	// Otherwise the package gives the version. See nssVersionAgrees for the
	// cross-check.
	{Name: "NSS", Files: []string{"libnss3.so", "libnss3.so.*", "nss3.dll", "libnss3.dylib"},
		Version: regexp.MustCompile(`Version: NSS (3\.\d+(?:\.\d+)?)|\x00(3\.\d{2,3})\x00`)},

	// Libgcrypt (GnuPG's library): "Libgcrypt 1.10.0".
	{Name: "Libgcrypt", Files: []string{"libgcrypt.so.*", "libgcrypt-*.so*", "libgcrypt-*.dll", "libgcrypt.*.dylib"},
		Version: regexp.MustCompile(`Libgcrypt (\d+\.\d+\.\d+)`)},

	// Nettle (used by GnuTLS): no version text; the package gives it.
	{Name: "Nettle", Files: []string{"libnettle.so.*", "libnettle-*.so*", "libnettle-*.dll", "libnettle.*.dylib"}},

	// libssh (SSH library, not OpenSSH): "libssh-0.9.6".
	{Name: "libssh", Files: []string{"libssh.so.*", "libssh-*.so*", "libssh.dll", "libssh.*.dylib"},
		Version: regexp.MustCompile(`libssh-(\d+\.\d+\.\d+)`)},

	// wolfSSL (embedded TLS library): "wolfSSL 5.7.2". Checked on Debian 13's
	// libwolfssl.so.42 (5.7.2). Its post-quantum support is a build option
	// (see marks).
	{Name: "wolfSSL", Files: []string{"libwolfssl.so.*", "libwolfssl-*.dll", "wolfssl.dll", "libwolfssl.*.dylib"},
		Version: regexp.MustCompile(`wolfSSL (\d+\.\d+\.\d+)`)},

	// Mbed TLS (embedded TLS library), listed by its crypto library, which
	// every program using it needs: libmbedcrypto (3.x) or libtfpsacrypto
	// (4.x). Debian 13's 3.6.6 has no version text; the package gives it.
	{Name: "Mbed TLS", Files: []string{"libmbedcrypto.so.*", "libtfpsacrypto.so.*", "mbedcrypto.dll", "libmbedcrypto.*.dylib"},
		Version: regexp.MustCompile(`(?i)mbed TLS (\d+\.\d+\.\d+)`)},

	// Botan (C++ library with its own TLS): "Botan 3.12.0 (unreleased,
	// distribution 'Debian')" in Debian 13's libbotan-3.so.12.
	{Name: "Botan", Files: []string{"libbotan-3.so.*", "libbotan-2.so.*", "botan.dll", "libbotan-3.*.dylib"},
		Version: regexp.MustCompile(`Botan (\d+\.\d+\.\d+)`)},

	// liboqs (Open Quantum Safe): post-quantum algorithms. (No version
	// pattern checked yet; the package gives the version.)
	{Name: "liboqs", Files: []string{"liboqs.so.*"}},
}

// providerNames name the OpenSSL 3 provider modules (in the "MODULESDIR"
// folder, ossl-modules). Any other module there is listed by its file
// name.
var providerNames = map[string]string{
	"fips.so":        "OpenSSL FIPS provider",
	"legacy.so":      "OpenSSL legacy provider",
	"default.so":     "OpenSSL default provider",
	"oqsprovider.so": catalogue.OQSProvider,
}

// marks are the texts that show that a library's file has an algorithm, for
// the libraries whose version does not tell (catalogue.InFile). Any one of an
// algorithm's texts will do.
var marks = map[string]map[string][]string{
	// GnuTLS has this in its table of groups only when it was built with a
	// post-quantum back end (leancrypto or liboqs); without one the hybrid
	// groups are left out of the library altogether.
	"GnuTLS": {catalogue.MLKEM: {"X25519-MLKEM768"}},

	// Botan lists its TLS key exchange groups as "x25519/ML-KEM-768",
	// "secp256r1/ML-KEM-768" (Botan 3.x; the pool of strings may share the
	// tail, so only the front is looked for).
	"Botan": {catalogue.MLKEM: {"/ML-KEM"}},

	// wolfSSL has ML-KEM only if built with it. A build that has it holds
	// the exported function wc_MlKemKey_Init, which survives stripping;
	// checked against a build made with --enable-mlkem and Debian's 5.7.2,
	// which has no such function.
	//
	// Releases before 5.8.0 name it wc_KyberKey_Init, and that must not
	// count: their TLS groups use wolfSSL's own code numbers (12103 and the
	// like, not X25519MLKEM768's 4588), so no other library's post-quantum
	// key exchange works with them. From 5.8.0 wc_KyberKey_Init is only a
	// macro (checked in the source of 5.7.6, 5.8.0 and 5.8.4).
	"wolfSSL": {catalogue.MLKEM: {"wc_MlKemKey_Init"}},

	// AWS-LC names the algorithm in its list of objects, from 1.36.0 on. The
	// draft before it is "Kyber768", which must not count.
	"AWS-LC": {catalogue.MLKEM: {"MLKEM768"}},

	// BoringSSL's list has the TLS group.
	"BoringSSL": {catalogue.MLKEM: {catalogue.HybridGroup}},

	"Mbed TLS": {catalogue.MLKEM: {"ML-KEM", "MLKEM"}, catalogue.MLDSA: {"ML-DSA", "MLDSA"}},
}

// wolfSSLGroupTexts show ML-KEM in a wolfSSL linked into a program
// (builtin.go), where a stripped file keeps the group names but not the
// function's: the name from 5.8.0, and the one that replaced it (seen in 5.8.4
// and 5.9). "P256_KYBER_LEVEL3" is not one of them: it is the draft's.
var wolfSSLGroupTexts = []string{"P256_ML_KEM_768", "SecP256r1MLKEM768"}

// lookFor looks in a library's file for the algorithms that only the file can
// tell of, and says which it looked for and which are there.
func (f *Found) lookFor(contents []byte) {
	for _, algorithm := range catalogue.InFile(f.Name) {
		texts := marks[f.Name][algorithm]
		if len(texts) == 0 {
			continue
		}
		f.saw(algorithm, containsAny(contents, texts))
	}
}

// saw records that an algorithm was looked for, and whether it was there.
func (f *Found) saw(algorithm string, there bool) {
	f.LookedFor = append(f.LookedFor, algorithm)
	if there {
		f.FoundInFile = append(f.FoundInFile, algorithm)
	}
}

func containsAny(contents []byte, texts []string) bool {
	return slices.ContainsFunc(texts, func(text string) bool { return bytes.Contains(contents, []byte(text)) })
}

// nssMLKEMText is in NSS's table of key exchange groups only when it was
// built with ML-KEM (NSS 3.105 or later).
var nssMLKEMText = []byte("MLKEM768X25519")

// nssVersionAgrees checks a version read from an NSS file against the
// file's own ML-KEM text. The version is a lone string with nothing
// around it to prove what it is, so it is trusted only when the file
// agrees: ML-KEM text present exactly when the version is 3.105 or later.
// If they disagree the version is not used, and the library is reported
// with its version not known.
func nssVersionAgrees(version string, contents []byte) bool {
	can := catalogue.Of(catalogue.Evidence{Name: "NSS", Version: version})
	return can.Can(catalogue.MLKEM) == bytes.Contains(contents, nssMLKEMText)
}
