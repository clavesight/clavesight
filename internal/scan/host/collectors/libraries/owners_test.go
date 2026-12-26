package libraries

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// packages is a package manager made of a map: path -> "name version".
type packages map[string]string

func (p packages) Owner(path string) (subject.Owner, bool, error) {
	if path == "/broken" {
		return subject.Owner{}, false, errors.New("the package manager failed")
	}
	name, version, found := strings.Cut(p[path], " ")
	return subject.Owner{Name: name, Upstream: version, Package: &softwarereport.Package{Name: name}}, found, nil
}

func (p packages) BaseSystemNote(path string) string {
	if path == "/base" {
		return "part of FreeBSD"
	}
	return ""
}

// What a library is given by the package that owns it.
func TestFindOwners(t *testing.T) {
	const inside = "/var/lib/docker/overlay2/0123/diff/usr/lib/libnss3.so"
	owned := packages{"/nss": "libnss3 3.110", "/firefox": "firefox 153", "/openssl": "libssl3t64 3.5.4", "/fips": "openssl-fips-provider 3.0.7",
		"/oqs": "oqs-provider 0.9", "/empty": "libnettle8 ", inside: "libnss3 3.110"}
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "NSS", Path: "/nss"}, {Name: "NSS", Path: "/firefox"}, {Name: "OpenSSL", UpstreamVersion: "3.5.1", Path: "/openssl"},
		{Name: "OpenSSL FIPS provider", Path: "/fips"}, {Name: "Open Quantum Safe provider", Path: "/oqs"}, {Name: "Nettle", Path: "/empty"},
		{Name: "NSS", Path: inside}, {Name: "OpenSSL", Path: "/base"}, {Name: "OpenSSL", Path: "/opt/own"}, {Name: "OpenSSL", Path: "/broken"},
	}}
	names := Collector{}.FindOwners(report, owned)
	if want := []string{"libnss3", "firefox", "libssl3t64", "openssl-fips-provider", "oqs-provider", "libnettle8"}; !slices.Equal(names, want) {
		t.Errorf("owners %q, want %q", names, want)
	}
	got := []string{}
	for _, l := range report.Libraries {
		line := l.Path + " " + l.UpstreamVersion
		if l.Package != nil {
			line += " from " + l.Package.Name
		}
		if l.NotFromPackage {
			line += " from no package"
		}
		got = append(got, line)
	}
	want := []string{"/nss 3.110 from libnss3", "/firefox  from firefox", "/openssl 3.5.1 from libssl3t64", "/fips  from openssl-fips-provider",
		"/oqs 0.9 from oqs-provider", "/empty  from libnettle8", inside + " ", "/base ", "/opt/own  from no package", "/broken "}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Equal(report.Notes, []string{"OpenSSL: part of FreeBSD"}) || !slices.Equal(report.Problems, []string{"the package manager failed"}) {
		t.Errorf("notes %q, problems %q", report.Notes, report.Problems)
	}
}

// Libraries that share an OPENSSLDIR share its openssl.cnf.
func TestGroupByFolder(t *testing.T) {
	o := groupByFolder([]libfiles.Found{{Path: "/a", OpenSSLDir: "/etc/ssl"}, {Path: "/n"}, {Path: "/b", OpenSSLDir: "/opt/ssl"}, {Path: "/c", OpenSSLDir: "/etc/ssl", FollowsFIPSMode: true}})
	if !slices.Equal(o.folders, []string{"/etc/ssl", "/opt/ssl"}) || !slices.Equal(o.users["/etc/ssl"], []string{"/a", "/c"}) || len(o.users) != 2 {
		t.Errorf("%+v", o)
	}
	if !o.followsFIPS[filepath.Join("/etc/ssl", "openssl.cnf")] || o.followsFIPS[filepath.Join("/opt/ssl", "openssl.cnf")] {
		t.Errorf("FIPS: %v", o.followsFIPS)
	}
}

// SUSE's OpenSSL 1.1 and 3 share a folder and not a settings file (seen with strace on openSUSE
// Leap 15.6, 2026-12-26).
func TestOpenSSLWithItsOwnConfig(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"openssl.cnf": "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nGroups = P-256\n",
		"openssl-1_1.cnf": "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nMaxProtocol = TLSv1.2\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := groupByFolder([]libfiles.Found{{Path: "/3", OpenSSLDir: "/", OpenSSLConfig: "openssl.cnf"}, {Path: "/1.1", OpenSSLDir: "/", OpenSSLConfig: "openssl-1_1.cnf"}})
	if len(o.folders) != 1 || len(o.users["/"]) != 2 {
		t.Errorf("the folder: %+v", o)
	}
	report := &hostreport.Report{}
	readOpenSSLConfigs(report, root, o)
	if len(report.OpenSSLConfigs) != 2 {
		t.Fatalf("%+v, problems %q", report.OpenSSLConfigs, report.Problems)
	}
	for i, want := range []string{"/3 Groups = P-256", "/1.1 MaxProtocol = TLSv1.2"} {
		config := report.OpenSSLConfigs[i]
		if got := strings.Join(config.Libraries, " ") + " " + strings.Join(config.Settings, " "); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Places with libraries of their own, and files that are part of a library.
func TestOwnLibraries(t *testing.T) {
	for path, want := range map[string]bool{"/usr/bin/curl": false, "/snap/core/1/usr/bin/x": true, "/home/u/snap/x": false, "/var/lib/flatpak/app/x": true,
		"/var/lib/docker/overlay2/0123/diff/usr/bin/x": true} {
		if ownLibraries(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
	for name, want := range map[string]bool{"libcrypto.so.3": true, "libssl.so.3": true, "libsmime3.so": true, "libcurl.so.4": false, "curl": false} {
		if isCryptoFamily(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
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
