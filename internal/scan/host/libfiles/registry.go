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
// This file is the table of libraries. Like the protocol registries, it
// records facts (names, file names, version patterns, and what each
// version can do), not judgements: the security policy classifies the
// primitives.
package libfiles

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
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
	// LibreSSL (OpenBSD's fork of OpenSSL): its libcrypto says "LibreSSL
	// 3.9.2". (Pattern not yet checked against a real file.)
	{Name: "LibreSSL", Files: openSSLFiles,
		Version: regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`), RequireVersion: true},

	// OpenSSL: "OpenSSL 3.5.9 29 Sep 2026", or on RHEL 8
	// "OpenSSL 1.1.1k  FIPS 25 Mar 2021".
	{Name: "OpenSSL", Files: openSSLFiles,
		Version: regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?)`)},

	// GnuTLS: "GnuTLS 3.8.10".
	{Name: "GnuTLS", Files: []string{"libgnutls.so.*", "libgnutls-*.dll", "libgnutls.*.dylib"},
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
	{Name: "NSS", Files: []string{"libnss3.so", "nss3.dll"},
		Version: regexp.MustCompile(`Version: NSS (3\.\d+(?:\.\d+)?)|\x00(3\.\d{2,3})\x00`)},

	// Libgcrypt (GnuPG's library): "Libgcrypt 1.10.0".
	{Name: "Libgcrypt", Files: []string{"libgcrypt.so.*"},
		Version: regexp.MustCompile(`Libgcrypt (\d+\.\d+\.\d+)`)},

	// Nettle (used by GnuTLS): no version text; the package gives it.
	{Name: "Nettle", Files: []string{"libnettle.so.*"}},

	// libssh (SSH library, not OpenSSH): "libssh-0.9.6".
	{Name: "libssh", Files: []string{"libssh.so.*"},
		Version: regexp.MustCompile(`libssh-(\d+\.\d+\.\d+)`)},

	// wolfSSL (embedded TLS library): "wolfSSL 5.7.2". Checked on Debian 13's
	// libwolfssl.so.42 (5.7.2). Its post-quantum support is a build option;
	// the text that shows it is not known yet (see details).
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
	"oqsprovider.so": "Open Quantum Safe provider (oqsprovider)",
}

// The primitives the policy classifies, by library and version. They are
// facts ("GnuTLS-without-ML-KEM"), and the policy decides what they mean.
const (
	primitiveOpenSSL10 = "OpenSSL-1.0-or-older"
	primitiveOpenSSL11 = "OpenSSL-1.1"
	primitiveOpenSSL30 = "OpenSSL-3.0-to-3.4"
	primitiveOpenSSL35 = "OpenSSL-3.5-or-later"

	// GnuTLS turned TLS 1.3 on in 3.6.5, and added the hybrid ML-KEM
	// groups (X25519MLKEM768, SecP256r1MLKEM768) in 3.8.8. ML-KEM is only
	// there when GnuTLS was built with leancrypto or liboqs: Red Hat's
	// 3.8.10 (RHEL 9 and 10) is, Debian 13's 3.8.9 is not.
	primitiveGnuTLSOld       = "GnuTLS-3.6.4-or-older"
	primitiveGnuTLSNoPQ      = "GnuTLS-3.6.5-to-3.8.7"
	primitiveGnuTLSBuiltNoPQ = "GnuTLS-without-ML-KEM"
	primitiveGnuTLSWithMLKEM = "GnuTLS-with-ML-KEM"

	// NSS added the hybrid group mlkem768x25519 to TLS in 3.105
	// (September 2024), and made it a default group in 3.118.
	primitiveNSSNoPQ = "NSS-3.104-or-older"
	primitiveNSSPQ   = "NSS-3.105-or-later"

	// Libgcrypt added ML-KEM in 1.11.0 (June 2024) and ML-DSA in 1.12.0
	// (January 2026). libssh can use it instead of OpenSSL.
	primitiveLibgcryptNoPQ = "Libgcrypt-1.10-or-older"
	primitiveLibgcryptPQ   = "Libgcrypt-1.11-or-later"

	// libssh added its post-quantum key exchanges (mlkem768x25519-sha256,
	// mlkem768nistp256-sha256, sntrup761x25519-sha512) in 0.12.0.
	primitiveLibsshNoPQ = "libssh-0.11-or-older"
	primitiveLibsshPQ   = "libssh-0.12-or-later"

	// LibreSSL had ML-KEM inside from 4.1 and as an API from 4.2, but
	// offers it in TLS (the hybrid key share MLKEM768_X25519, which is
	// X25519MLKEM768) only from 4.3.0 (release notes). Windows Server 2025
	// ships LibreSSL 3.8.2 as System32\libcrypto.dll.
	primitiveLibreSSLNoPQ = "LibreSSL-4.2-or-older"
	primitiveLibreSSLPQ   = "LibreSSL-4.3-or-later"
)

// gnuTLSMLKEMText is in GnuTLS's table of groups only when it was built
// with a post-quantum back end (leancrypto or liboqs); without one the
// hybrid groups are left out of the library altogether.
var gnuTLSMLKEMText = []byte("X25519-MLKEM768")

// For the libraries compiled into programs (builtin.go).
const (
	// Libraries that show what they were built with: Mbed TLS (no release
	// has post-quantum cryptography yet, but one is coming, so the file is
	// asked) and Botan (3.x has ML-KEM in TLS as the group x25519/ML-KEM-768).
	primitiveMbedTLSNoPQ = "MbedTLS-without-post-quantum"
	primitiveMbedTLSPQ   = "MbedTLS-with-post-quantum"
	primitiveBotanNoPQ   = "Botan-without-ML-KEM"
	primitiveWolfSSLNoPQ = "wolfSSL-without-ML-KEM"
	primitiveWolfSSLPQ   = "wolfSSL-with-ML-KEM"
	primitiveBotanPQ     = "Botan-with-ML-KEM"

	primitiveRustlsNoPQ    = "rustls-without-ML-KEM"
	primitiveRustlsPQ      = "rustls-with-ML-KEM"
	primitiveBoringSSLNoPQ = "BoringSSL-without-ML-KEM"
	primitiveBoringSSLPQ   = "BoringSSL-with-ML-KEM"
	primitiveSSHClientNoPQ = "SSH-client-no-post-quantum"
	primitiveSSHClientPQ   = "SSH-client-post-quantum"
)

// AllPrimitives lists every primitive this package can give a library.
// The policy's tests use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	return []string{primitiveOpenSSL10, primitiveOpenSSL11, primitiveOpenSSL30, primitiveOpenSSL35,
		primitiveGnuTLSOld, primitiveGnuTLSNoPQ, primitiveGnuTLSBuiltNoPQ, primitiveGnuTLSWithMLKEM,
		primitiveNSSNoPQ, primitiveNSSPQ, primitiveLibgcryptNoPQ, primitiveLibgcryptPQ,
		primitiveLibsshNoPQ, primitiveLibsshPQ, primitiveLibreSSLNoPQ, primitiveLibreSSLPQ,
		primitiveRustlsNoPQ, primitiveRustlsPQ, primitiveBoringSSLNoPQ, primitiveBoringSSLPQ,
		primitiveSSHClientNoPQ, primitiveSSHClientPQ,
		primitiveMbedTLSNoPQ, primitiveMbedTLSPQ, primitiveBotanNoPQ, primitiveBotanPQ,
		primitiveWolfSSLNoPQ, primitiveWolfSSLPQ}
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
	capabilities, _ := details("NSS", version, nil)
	hasMLKEMVersion := len(capabilities) > 0
	return hasMLKEMVersion == bytes.Contains(contents, nssMLKEMText)
}

// Details gives what a library version can do, for a library whose
// version came from its package rather than from the file (NSS, Nettle).
// GnuTLS always has version text, so it never needs this.
func Details(name, version string) (capabilities, primitives []string) {
	return details(name, version, nil)
}

// details gives what a library version can do (capabilities, for people
// to read) and its primitives (for the policy). contents is the library
// file, for the one fact the version cannot give: whether GnuTLS was
// built with ML-KEM. Only facts that are certain are given.
//
// Nettle gets capabilities but no primitives: no Nettle release has
// ML-KEM or ML-DSA (4.0 added only SLH-DSA), and GnuTLS, its main user,
// gets its post-quantum algorithms from leancrypto instead, so judging
// Nettle would flag every Linux machine without saying anything useful.
func details(name, version string, contents []byte) (capabilities, primitives []string) {
	if capabilities, primitives, ok := detailsFromFile(name, contents); ok {
		return capabilities, primitives
	}
	major, minor, patch, ok := versionNumbers(version)
	if !ok {
		return []string{}, []string{}
	}
	atLeast := func(a, b, c int) bool {
		return major > a || (major == a && (minor > b || (minor == b && patch >= c)))
	}

	capabilities = []string{}
	switch name {
	case "OpenSSL":
		if atLeast(1, 1, 1) {
			capabilities = append(capabilities, "TLS 1.3")
		}
		switch {
		case !atLeast(1, 1, 0):
			primitives = []string{primitiveOpenSSL10}
		case major == 1:
			primitives = []string{primitiveOpenSSL11}
		case !atLeast(3, 5, 0):
			capabilities = append(capabilities, "providers")
			primitives = []string{primitiveOpenSSL30}
		default:
			// OpenSSL 3.5 (April 2025) added ML-KEM, ML-DSA and SLH-DSA.
			capabilities = append(capabilities, "providers", "ML-KEM", "ML-DSA", "SLH-DSA")
			primitives = []string{primitiveOpenSSL35}
		}
	case "GnuTLS":
		switch {
		case !atLeast(3, 6, 5):
			primitives = []string{primitiveGnuTLSOld}
		case !atLeast(3, 8, 8):
			capabilities = append(capabilities, "TLS 1.3")
			primitives = []string{primitiveGnuTLSNoPQ}
		case !bytes.Contains(contents, gnuTLSMLKEMText):
			capabilities = append(capabilities, "TLS 1.3")
			primitives = []string{primitiveGnuTLSBuiltNoPQ}
		default:
			capabilities = append(capabilities, "TLS 1.3", "ML-KEM")
			primitives = []string{primitiveGnuTLSWithMLKEM}
		}
	case "NSS":
		if atLeast(3, 105, 0) {
			capabilities = append(capabilities, "ML-KEM")
			if atLeast(3, 118, 0) {
				capabilities = append(capabilities, "ML-KEM on by default")
			}
			primitives = []string{primitiveNSSPQ}
		} else {
			primitives = []string{primitiveNSSNoPQ}
		}
	case "Libgcrypt":
		if atLeast(1, 11, 0) {
			capabilities = append(capabilities, "ML-KEM")
			if atLeast(1, 12, 0) {
				capabilities = append(capabilities, "ML-DSA")
			}
			primitives = []string{primitiveLibgcryptPQ}
		} else {
			primitives = []string{primitiveLibgcryptNoPQ}
		}
	case "libssh":
		if atLeast(0, 12, 0) {
			capabilities = append(capabilities, "ML-KEM", "sntrup761")
			primitives = []string{primitiveLibsshPQ}
		} else {
			primitives = []string{primitiveLibsshNoPQ}
		}
	case "LibreSSL":
		capabilities = append(capabilities, "TLS 1.3") // since LibreSSL 3.2, older than any still met
		if atLeast(4, 3, 0) {
			capabilities = append(capabilities, "ML-KEM")
			primitives = []string{primitiveLibreSSLPQ}
		} else {
			primitives = []string{primitiveLibreSSLNoPQ}
		}
	case "Nettle":
		if atLeast(4, 0, 0) {
			capabilities = append(capabilities, "SLH-DSA")
		}
	}
	if primitives == nil {
		primitives = []string{}
	}
	return capabilities, primitives
}

// AtLeast says whether a version ("3.5.9", "3.110") is at least
// major.minor.patch. An unreadable version is not.
func AtLeast(version string, major, minor, patch int) bool {
	a, b, c, ok := versionNumbers(version)
	if !ok {
		return false
	}
	return a > major || (a == major && (b > minor || (b == minor && c >= patch)))
}

// versionNumbers reads "3.5.9" (or "1.1.1k": the letter is ignored) as
// three numbers. A version with two parts, such as NSS's "3.110", has
// patch 0.
func versionNumbers(version string) (major, minor, patch int, ok bool) {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) == 2 {
		parts = append(parts, "0")
	}
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	numbers := [3]int{}
	for i, part := range parts {
		digits := strings.TrimRight(part, "abcdefghijklmnopqrstuvwxyz")
		n, err := strconv.Atoi(digits)
		if err != nil {
			return 0, 0, 0, false
		}
		numbers[i] = n
	}
	return numbers[0], numbers[1], numbers[2], true
}

// Text that shows what a library was built with, for the libraries whose
// post-quantum support is judged by the file and not by the version.
var (
	// Botan lists its TLS key exchange groups as "x25519/ML-KEM-768",
	// "secp256r1/ML-KEM-768" (Botan 3.x; the pool of strings may share the
	// tail, so only the front is looked for).
	botanMLKEMText = []byte("/ML-KEM")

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
	wolfSSLMLKEMText = []byte("wc_MlKemKey_Init")

	// The same for wolfSSL linked into a program (builtin.go), where a
	// stripped file keeps the group names but not the function's: the name
	// from 5.8.0, and the one that replaced it (seen in 5.8.4 and 5.9).
	// "P256_KYBER_LEVEL3" is not one of them: it is the draft's.
	wolfSSLGroupTexts = [][]byte{[]byte("P256_ML_KEM_768"), []byte("SecP256r1MLKEM768")}

	// Mbed TLS has no post-quantum algorithm in any release checked (3.6.6;
	// ML-DSA and ML-KEM are on its roadmap), so its files are asked for the
	// standard algorithms' names, which a release that has them would hold.
)

// detailsFromFile judges Mbed TLS, wolfSSL and Botan from the file's contents.
// ok is false for any other library, and when there are no contents (the
// version alone cannot say).
func detailsFromFile(name string, contents []byte) (capabilities, primitives []string, ok bool) {
	if contents == nil {
		return nil, nil, false
	}
	switch name {
	case "Mbed TLS":
		capabilities = []string{}
		if bytes.Contains(contents, []byte("ML-KEM")) || bytes.Contains(contents, []byte("MLKEM")) {
			capabilities = append(capabilities, "ML-KEM")
		}
		if bytes.Contains(contents, []byte("ML-DSA")) || bytes.Contains(contents, []byte("MLDSA")) {
			capabilities = append(capabilities, "ML-DSA")
		}
		if len(capabilities) == 0 {
			return capabilities, []string{primitiveMbedTLSNoPQ}, true
		}
		return capabilities, []string{primitiveMbedTLSPQ}, true
	case "wolfSSL":
		if bytes.Contains(contents, wolfSSLMLKEMText) {
			return []string{"ML-KEM"}, []string{primitiveWolfSSLPQ}, true
		}
		return []string{}, []string{primitiveWolfSSLNoPQ}, true
	case "Botan":
		if bytes.Contains(contents, botanMLKEMText) {
			return []string{"TLS 1.3", "ML-KEM"}, []string{primitiveBotanPQ}, true
		}
		return []string{"TLS 1.3"}, []string{primitiveBotanNoPQ}, true
	}
	return nil, nil, false
}
