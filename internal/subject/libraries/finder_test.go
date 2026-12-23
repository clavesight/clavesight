package libraries

import (
	"strconv"
	"strings"
	"testing"
)

// A library's users are counted, with the first ten named.
func TestLinkedByText(t *testing.T) {
	if got := linkedByText(nil); got != "" {
		t.Errorf("none: %q", got)
	}
	paths := []string{}
	for i := range 12 {
		paths = append(paths, "/usr/bin/p"+strconv.Itoa(i))
	}
	got := linkedByText(paths)
	if !strings.HasPrefix(got, "12 programs or modules: /usr/bin/p0, ") || !strings.HasSuffix(got, "/usr/bin/p9, ...") {
		t.Errorf("twelve: %q", got)
	}
}

// Firefox's version is not its bundled NSS's version.
func TestPackageVersionIsLibrarys(t *testing.T) {
	for pkg, want := range map[string]bool{"libnss3": true, "nss": true, "firefox-esr": false, "thunderbird": false} {
		if packageVersionIsLibrarys("NSS", pkg) != want {
			t.Errorf("%s", pkg)
		}
	}
}

// Each distribution's own names for the packages, and packages that ship a
// copy of a library and are not named after it.
func TestPackagesNamedAfterLibraries(t *testing.T) {
	for library, packages := range map[string]string{
		"OpenSSL":   "openssl-libs libssl3t64 libcrypto3 libopenssl3 openssl35 FreeBSD-openssl-lib",
		"LibreSSL":  "libressl4.4-libcrypto",
		"AWS-LC":    "aws-lc awslc",
		"GnuTLS":    "gnutls libgnutls30t64",
		"NSS":       "nss libnss3 mozilla-nss",
		"Nettle":    "nettle libnettle9",
		"Libgcrypt": "libgcrypt libgcrypt20",
		"libssh":    "libssh libssh-4 libssh4",
		"liboqs":    "liboqs liboqs8",
		"Mbed TLS":  "mbedtls libmbedcrypto16",
		"Botan":     "botan3-libs libbotan-3-12",
		"wolfSSL":   "wolfssl libwolfssl42t64",
	} {
		for _, name := range strings.Fields(packages) {
			if !packageVersionIsLibrarys(library, name) {
				t.Errorf("%s: %s is its package", library, name)
			}
		}
		if packageVersionIsLibrarys(library, "vendor-agent") {
			t.Errorf("%s: vendor-agent only ships a copy", library)
		}
	}
	if packageVersionIsLibrarys("OpenSSL", "aws-lc") || packageVersionIsLibrarys("BoringSSL", "chromium") {
		t.Error("another library's version")
	}
}

// AWS-LC offers ML-KEM by itself from 1.68.0, but not in its FIPS branches.
func TestAWSLCOffersMLKEM(t *testing.T) {
	for version, want := range map[string]bool{"1.36.0": false, "1.67.0": false, "1.68.0": true, "2.0.18": false, "3.0.0": false, "4.0.0": true, "5.14.0": true, "": false} {
		if awsLCOffersMLKEM(version) != want {
			t.Errorf("%q", version)
		}
	}
}
