package packages

import (
	"strings"
	"testing"
)

// pkgOutput is real output of "pkg query pkgFormat" from FreeBSD 15.1,
// plus a made-up package with an epoch (",1").
const pkgOutput = "gettext-runtime\t1.0_2\tFreeBSD:15:amd64\n" +
	"pkg\t2.9.2\tFreeBSD:15:amd64\n" +
	"sudo\t1.9.17p2_3\tFreeBSD:15:amd64\n" +
	"openssl35\t3.5.4_1,1\tFreeBSD:15:amd64\n"

func TestParsePkgList(t *testing.T) {
	list := parsePkgList(pkgOutput)
	got := []string{}
	for _, p := range list {
		got = append(got, p.Name+" "+p.FullVersion()+" "+p.Arch)
	}
	if strings.Join(got, "|") != "gettext-runtime 1.0_2 amd64|pkg 2.9.2 amd64|sudo 1.9.17p2_3 amd64|openssl35 3.5.4_1,1 amd64" {
		t.Fatalf("got %v", got)
	}
	// No official purl type exists for FreeBSD yet; "freebsd" is what
	// other tools use. The epoch's comma is escaped.
	if purl := list[2].PURL(); purl != "pkg:freebsd/sudo@1.9.17p2_3?arch=amd64" {
		t.Errorf("purl = %s", purl)
	}
	if purl := list[3].PURL(); purl != "pkg:freebsd/openssl35@3.5.4_1%2C1?arch=amd64" {
		t.Errorf("purl = %s", purl)
	}
	// The software's own version, without the port's revision and epoch.
	for i, want := range []string{"1.0", "2.9.2", "1.9.17p2", "3.5.4"} {
		if got := list[i].Upstream(); got != want {
			t.Errorf("%s upstream = %q, want %q", list[i].Name, got, want)
		}
	}
}

func TestBaseSystemNote(t *testing.T) {
	p := &Pkg{}
	for _, path := range []string{"/lib/libcrypto.so.35", "/usr/lib/libssl.so.35", "/usr/lib/ossl-modules/legacy.so", "/usr/bin/ssh"} {
		if !strings.Contains(p.BaseSystemNote(path), "base system") {
			t.Errorf("%s should be part of the base system", path)
		}
	}
	for _, path := range []string{"/usr/local/lib/libcrypto.so.17", "/opt/vendor/libcrypto.so", "/library/x"} {
		if note := p.BaseSystemNote(path); note != "" {
			t.Errorf("%s should not be part of the base system: %s", path, note)
		}
	}
}

func TestFreeBSDCryptoPackages(t *testing.T) {
	for _, name := range []string{"openssl", "openssl35", "openssl33", "openssh-portable", "gnutls", "libressl"} {
		if !IsCrypto(name) {
			t.Errorf("%s should be a cryptography package", name)
		}
	}
	for _, name := range []string{"openssl-doc-x", "opensslx", "sudo"} {
		if IsCrypto(name) {
			t.Errorf("%s should not be a cryptography package", name)
		}
	}
}
