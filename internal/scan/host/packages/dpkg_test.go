package packages

import (
	"strings"
	"testing"
)

// dpkgOutput is real output of "dpkg-query -W -f dpkgFormat" from Debian
// 13 (a few lines of it): an installed package with an epoch, one without
// a Debian revision, a "t64" package, and one removed with its settings
// left behind ("rc"), which must be left out.
const dpkgOutput = "ii \tca-certificates-java\t20240118\tall\n" +
	"ii \tlibssl3t64\t3.5.10-1~deb13u1\tamd64\n" +
	"ii \topenssh-server\t1:10.0p1-7+deb13u4\tamd64\n" +
	"rc \tlibssl3\t3.0.11-1~deb12u2\tamd64\n" +
	"hi \tlibnss3\t2:3.110-1+deb13u5\tamd64\n"

func TestParseDpkgList(t *testing.T) {
	list := parseDpkgList(dpkgOutput, "debian")
	names := []string{}
	for _, p := range list {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "ca-certificates-java,libssl3t64,openssh-server,libnss3" {
		t.Fatalf("packages = %v (the removed libssl3 must be left out, the held libnss3 kept)", names)
	}

	tests := []struct {
		p                 Package
		fullVersion, purl string
	}{
		{list[0], "20240118", "pkg:deb/debian/ca-certificates-java@20240118?arch=all"},
		{list[1], "3.5.10-1~deb13u1", "pkg:deb/debian/libssl3t64@3.5.10-1~deb13u1?arch=amd64"},
		// The epoch stays in a Debian package's purl version; "+" is %2B.
		{list[2], "1:10.0p1-7+deb13u4", "pkg:deb/debian/openssh-server@1:10.0p1-7%2Bdeb13u4?arch=amd64"},
	}
	for _, test := range tests {
		if test.p.FullVersion() != test.fullVersion || test.p.PURL() != test.purl {
			t.Errorf("%s: version %q, purl %q; want %q, %q", test.p.Name, test.p.FullVersion(), test.p.PURL(), test.fullVersion, test.purl)
		}
	}
	if p := list[2]; p.Epoch != "1" || p.Version != "10.0p1" || p.Release != "7+deb13u4" {
		t.Errorf("openssh-server split as %q / %q / %q", p.Epoch, p.Version, p.Release)
	}
}

func TestSplitDebianVersion(t *testing.T) {
	tests := map[string][3]string{
		"3.5.10-1~deb13u1":  {"", "3.5.10", "1~deb13u1"},
		"2:3.110-1+deb13u5": {"2", "3.110", "1+deb13u5"},
		"20240118":          {"", "20240118", ""},
		"1.2-beta-3ubuntu1": {"", "1.2-beta", "3ubuntu1"}, // the revision is after the last hyphen
		"1:2.4.47-2+b1":     {"1", "2.4.47", "2+b1"},
	}
	for full, want := range tests {
		epoch, upstream, revision := splitDebianVersion(full)
		if [3]string{epoch, upstream, revision} != want {
			t.Errorf("%s: got %q %q %q, want %v", full, epoch, upstream, revision, want)
		}
	}
}

func TestParseDpkgOwners(t *testing.T) {
	tests := map[string]string{
		// Real output from Debian 13.
		"libssl3t64:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3\n": "libssl3t64:amd64",
		// Two owners, and a package without an architecture.
		"libfoo:amd64, libfoo:i386: /usr/share/doc/libfoo\n": "libfoo:amd64|libfoo:i386",
		"openssl: /usr/bin/openssl\n":                        "openssl",
		// A diverted file: the diversion lines are not owners.
		"diversion by dash from: /bin/sh\ndiversion by dash to: /bin/sh.distrib\ndash: /bin/sh\n": "dash",
	}
	for output, want := range tests {
		if got := strings.Join(parseDpkgOwners(output), "|"); got != want {
			t.Errorf("%q: got %q, want %q", output, got, want)
		}
	}
}

func TestMergedUsrAlternative(t *testing.T) {
	tests := map[string]string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3": "/lib/x86_64-linux-gnu/libssl.so.3",
		"/lib/x86_64-linux-gnu/libssl.so.3":     "/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib64/libcrypto.so.3":             "/lib64/libcrypto.so.3",
		"/usr/bin/ssh":                          "/bin/ssh",
		"/opt/vendor/lib/libcrypto.so.3":        "",
		"/usr/libexec/x":                        "", // not one of the merged folders
		"/library/x":                            "",
	}
	for path, want := range tests {
		if got := mergedUsrAlternative(path); got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
	if got := escapeWildcards("/opt/a*b/[x]?"); got != `/opt/a\*b/\[x\]\?` {
		t.Errorf("escapeWildcards = %s", got)
	}
}

func TestDebianCryptoPackages(t *testing.T) {
	for _, name := range []string{"libssl3", "libssl3t64", "libgnutls30t64", "libnss3", "openssh-server", "libssl1.1", "bouncycastle-pkix", "openssl35", "libressl4.4-libcrypto", "aws-lc"} {
		if !IsCrypto(name) {
			t.Errorf("%s should be a cryptography package", name)
		}
	}
	for _, name := range []string{"bash", "libssl-dev", "t64", "openssl-doc", "openssl3a", "openssl3.5", "xopenssl35"} {
		if IsCrypto(name) {
			t.Errorf("%s should not be a cryptography package", name)
		}
	}
}

// Which states count: tried with NetBird, whose set-up fails in a container without systemd.
func TestDpkgStates(t *testing.T) {
	output := ""
	for _, state := range []string{"ii ", "iF ", "iU ", "iW ", "it ", "iHR", "rc ", "un ", "i"} {
		output += state + "\t" + state + "\t1\tall\n"
	}
	names := []string{}
	for _, p := range parseDpkgList(output, "debian") {
		names = append(names, strings.TrimSpace(p.Name))
	}
	if got := strings.Join(names, ","); got != "ii,iF,iU,iW,it" {
		t.Errorf("got %s", got)
	}
}
