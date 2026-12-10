package packages

import (
	"strings"
	"testing"
)

// apkOutput is real output of "apk list --installed" from Alpine 3.25
// (apk-tools 3.0), with a made-up warning line and a package name with
// hyphens and digits, which must be split correctly.
const apkOutput = "alpine-baselayout-3.8.0-r0 x86_64 {alpine-baselayout} (GPL-2.0-only) [installed]\n" +
	"WARNING: opening /etc/apk/repositories: No such file or directory\n" +
	"ca-certificates-bundle-20261020-r0 x86_64 {ca-certificates} (MPL-2.0 AND MIT) [installed]\n" +
	"libcrypto3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]\n" +
	"py3-cryptography-44.0.0-r1 x86_64 {py3-cryptography} (Apache-2.0 OR BSD-3-Clause) [installed]\n"

func TestParseAPKList(t *testing.T) {
	list := parseAPKList(apkOutput, "alpine")
	got := []string{}
	for _, p := range list {
		got = append(got, p.Name+" "+p.FullVersion()+" "+p.Arch)
	}
	want := "alpine-baselayout 3.8.0-r0 x86_64|ca-certificates-bundle 20261020-r0 x86_64|libcrypto3 3.5.10-r0 x86_64|py3-cryptography 44.0.0-r1 x86_64"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %v", got)
	}
	if purl := list[2].PURL(); purl != "pkg:apk/alpine/libcrypto3@3.5.10-r0?arch=x86_64" {
		t.Errorf("purl = %s", purl)
	}
}

func TestSplitAPKNameVersion(t *testing.T) {
	tests := map[string]string{
		"libcrypto3-3.5.10-r0":           "libcrypto3|3.5.10|r0",
		"py3-cryptography-44.0.0-r1":     "py3-cryptography|44.0.0|r1",
		"libressl3.8-libcrypto-3.8.2-r0": "libressl3.8-libcrypto|3.8.2|r0",
		"busybox-1.38.0_git20260101-r9":  "busybox|1.38.0_git20260101|r9",
		"no-version":                     "",
		"name-abc-r0":                    "", // a version starts with a digit
		"name-1.0-x0":                    "", // the release is "rN"
	}
	for input, want := range tests {
		name, version, release, ok := splitAPKNameVersion(input)
		got := ""
		if ok {
			got = name + "|" + version + "|" + release
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", input, got, want)
		}
	}
}

func TestParseAPKOwner(t *testing.T) {
	// Real output from Alpine 3.25.
	if got := parseAPKOwner("/usr/lib/libcrypto.so.3 is owned by libcrypto3-3.5.10-r0\n"); got != "libcrypto3-3.5.10-r0" {
		t.Errorf("got %q", got)
	}
	if got := parseAPKOwner("ERROR: /nonexistent: Could not find owner package\n"); got != "" {
		t.Errorf("got %q for an unowned file", got)
	}
}

func TestAlpineCryptoPackages(t *testing.T) {
	for _, name := range []string{"libcrypto3", "libssl3", "openssl", "openssh-server", "libressl3.8-libcrypto", "gnutls"} {
		if !IsCrypto(name) {
			t.Errorf("%s should be a cryptography package", name)
		}
	}
}
