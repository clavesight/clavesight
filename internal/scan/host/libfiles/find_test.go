package libfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeLibrary writes a small file that starts like an ELF library and
// contains the given text, the way a real library contains its version.
func fakeLibrary(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	contents := "\x7fELF\x02\x01\x01\x00 padding " + text + " more padding"
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestFind builds a small RHEL 9-like folder tree and checks what is found.
func TestFind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the library folders in this test are Linux ones; a Windows build searches its own")
	}
	root := t.TempDir()
	lib := filepath.Join(root, "usr/lib64")
	fakeLibrary(t, filepath.Join(lib, "libcrypto.so.3.5.9"),
		`OpenSSL 3.5.9 29 Sep 2026 OPENSSLDIR: "/etc/pki/tls" MODULESDIR: "/usr/lib64/ossl-modules"`)
	os.Symlink("libcrypto.so.3.5.9", filepath.Join(lib, "libcrypto.so.3")) // the usual link: reported once
	fakeLibrary(t, filepath.Join(lib, "libssl.so.3.5.9"), "")              // part of OpenSSL: not listed separately
	fakeLibrary(t, filepath.Join(lib, "libgnutls.so.30.40.4"), "GnuTLS 3.8.10")
	fakeLibrary(t, filepath.Join(lib, "libnettle.so.8.10"), "no version text")
	fakeLibrary(t, filepath.Join(lib, "libssh.so.4.8.7"), "OpenSSL 1.1.1k  FIPS 25 Mar 2021 libssh-0.9.6") // contains OpenSSL's text too
	// Provider modules hold their version as a bare string; the FIPS one
	// (as Red Hat builds it) is older than the libcrypto beside it, and the
	// legacy one here holds two, so neither can be trusted.
	fakeLibrary(t, filepath.Join(lib, "ossl-modules/fips.so"),
		"\x00Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider\x003.0.7-eb57e3ee\x003.0.7\x00")
	fakeLibrary(t, filepath.Join(lib, "ossl-modules/legacy.so"), "\x00OpenSSL Legacy Provider\x003.5.9\x00 \x001.3.1\x00")
	os.WriteFile(filepath.Join(lib, "libgcrypt.so.20"), []byte("not an ELF file"), 0o644) // skipped
	// A second OpenSSL in a folder named by ld.so.conf, as vendor software might install.
	os.MkdirAll(filepath.Join(root, "etc/ld.so.conf.d"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/ld.so.conf"), []byte("include ld.so.conf.d/*.conf\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/ld.so.conf.d/vendor.conf"), []byte("# vendor\n/opt/vendor/lib\n"), 0o644)
	fakeLibrary(t, filepath.Join(root, "opt/vendor/lib/libcrypto.so.1.0.0"), "OpenSSL 1.0.2u  20 Dec 2019")

	found, problems := Find(root)
	if len(problems) > 0 {
		t.Errorf("problems: %v", problems)
	}
	got := []string{}
	for _, f := range found {
		got = append(got, f.Name+" "+f.Version+" "+strings.TrimPrefix(f.Path, root))
	}
	want := []string{
		"GnuTLS 3.8.10 /usr/lib64/libgnutls.so.30.40.4",
		"Nettle  /usr/lib64/libnettle.so.8.10",
		"OpenSSL 1.0.2u /opt/vendor/lib/libcrypto.so.1.0.0",
		"OpenSSL 3.5.9 /usr/lib64/libcrypto.so.3.5.9",
		"OpenSSL FIPS provider 3.0.7 /usr/lib64/ossl-modules/fips.so",
		"OpenSSL legacy provider  /usr/lib64/ossl-modules/legacy.so",
		"libssh 0.9.6 /usr/lib64/libssh.so.4.8.7",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	for _, f := range found {
		switch {
		case f.Name == "OpenSSL" && f.Version == "3.5.9":
			if f.OpenSSLDir != "/etc/pki/tls" || f.ModulesDir != "/usr/lib64/ossl-modules" ||
				strings.Join(f.Primitives, ",") != "OpenSSL-3.5-or-later" || !strings.Contains(strings.Join(f.Capabilities, ","), "ML-KEM") {
				t.Errorf("OpenSSL 3.5.9: %+v", f)
			}
		case f.Name == "OpenSSL FIPS provider":
			if f.Description != "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider" {
				t.Errorf("FIPS provider description %q", f.Description)
			}
		}
	}
}

func TestDetails(t *testing.T) {
	withMLKEM := []byte("...X25519-MLKEM768\x00SECP256R1-MLKEM768...")
	tests := []struct {
		name, version string
		contents      []byte
		capabilities  string
		primitives    string
	}{
		{"OpenSSL", "1.0.2u", nil, "", "OpenSSL-1.0-or-older"},
		{"OpenSSL", "1.1.1k", nil, "TLS 1.3", "OpenSSL-1.1"},
		{"OpenSSL", "1.1.0l", nil, "", "OpenSSL-1.1"},
		{"OpenSSL", "3.0.7", nil, "TLS 1.3,providers", "OpenSSL-3.0-to-3.4"},
		{"OpenSSL", "3.5.0", nil, "TLS 1.3,providers,ML-KEM,ML-DSA,SLH-DSA", "OpenSSL-3.5-or-later"},
		{"GnuTLS", "3.6.4", nil, "", "GnuTLS-3.6.4-or-older"},
		{"GnuTLS", "3.6.16", nil, "TLS 1.3", "GnuTLS-3.6.5-to-3.8.7"},
		{"GnuTLS", "3.8.7", withMLKEM, "TLS 1.3", "GnuTLS-3.6.5-to-3.8.7"},
		{"GnuTLS", "3.8.9", []byte("ML-DSA-65"), "TLS 1.3", "GnuTLS-without-ML-KEM"}, // Debian 13
		{"GnuTLS", "3.8.10", withMLKEM, "TLS 1.3,ML-KEM", "GnuTLS-with-ML-KEM"},      // RHEL 9 and 10
		{"NSS", "3.101", nil, "", "NSS-3.104-or-older"},                              // two-part version
		{"NSS", "3.105", nil, "ML-KEM", "NSS-3.105-or-later"},
		{"NSS", "3.124.0", nil, "ML-KEM,ML-KEM on by default", "NSS-3.105-or-later"},
		{"Libgcrypt", "1.10.0", nil, "", "Libgcrypt-1.10-or-older"},
		{"Libgcrypt", "1.11.0", nil, "ML-KEM", "Libgcrypt-1.11-or-later"},
		{"Libgcrypt", "1.12.0", nil, "ML-KEM,ML-DSA", "Libgcrypt-1.11-or-later"},
		{"libssh", "0.11.3", nil, "", "libssh-0.11-or-older"},
		{"libssh", "0.12.0", nil, "ML-KEM,sntrup761", "libssh-0.12-or-later"},
		{"Nettle", "3.10.1", nil, "", ""},
		{"Nettle", "4.0", nil, "SLH-DSA", ""},
		{"liboqs", "0.14.0", nil, "", ""},
		{"LibreSSL", "3.8.2", nil, "TLS 1.3", "LibreSSL-4.2-or-older"}, // Windows Server 2025
		{"LibreSSL", "4.3.0", nil, "TLS 1.3,ML-KEM", "LibreSSL-4.3-or-later"},
		{"OpenSSL", "", nil, "", ""}, // no version known: nothing claimed
	}
	for _, test := range tests {
		capabilities, primitives := details(test.name, test.version, test.contents)
		if strings.Join(capabilities, ",") != test.capabilities || strings.Join(primitives, ",") != test.primitives {
			t.Errorf("%s %s: %v %v", test.name, test.version, capabilities, primitives)
		}
	}
}

// TestNSSOnWindows checks Firefox's nss3.dll: the version is read from its
// lone version string, and trusted only when the file's ML-KEM text agrees.
// It also checks the "Version: NSS ..." text that libnss3.so carries on
// Linux, including a patch release's three-part version.
func TestNSSOnWindows(t *testing.T) {
	tests := []struct {
		name, text, version, capabilities string
	}{
		{"new", "\x003.134\x00 \x003.53.4\x00 MLKEM768X25519", "3.134", "ML-KEM,ML-KEM on by default"},
		{"old", "\x003.101\x00 \x003.53.4\x00", "3.101", ""},
		{"version new, no text", "\x003.134\x00", "", ""},
		{"version old, text present", "\x003.101\x00 MLKEM768X25519", "", ""},
		{"version text (Linux)", "Version: NSS 3.110\x00 MLKEM768X25519", "3.110", "ML-KEM"},
		{"patch release", "Version: NSS 3.125.1\x00 MLKEM768X25519", "3.125.1", "ML-KEM,ML-KEM on by default"},
		{"no version", "MLKEM768X25519", "", ""},
	}
	for _, test := range tests {
		path := filepath.Join(t.TempDir(), "nss3.dll")
		if err := os.WriteFile(path, []byte("MZ\x90\x00"+test.text), 0o644); err != nil {
			t.Fatal(err)
		}
		found, isIt, err := Identify(path)
		if err != nil || !isIt {
			t.Fatalf("%s: not identified: %v", test.name, err)
		}
		if found.Version != test.version || strings.Join(found.Capabilities, ",") != test.capabilities {
			t.Errorf("%s: version %q capabilities %v", test.name, found.Version, found.Capabilities)
		}
	}
}

// TestIdentifyRunning reads an old copy through another path than its name,
// as is done for a library replaced while programs still run it.
func TestIdentifyRunning(t *testing.T) {
	dir := t.TempDir()
	copyPath := filepath.Join(dir, "5f000-60000") // stands for /proc/<pid>/map_files/<range>
	fakeLibrary(t, copyPath, "OpenSSL 3.2.2 4 Jun 2026")

	found, ok, err := IdentifyRunning("/usr/lib64/libcrypto.so.3", copyPath)
	if err != nil || !ok {
		t.Fatalf("not identified: %v %v", ok, err)
	}
	if found.Name != "OpenSSL" || found.Version != "3.2.2" || found.Path != "/usr/lib64/libcrypto.so.3" {
		t.Errorf("found %+v", found)
	}
	for _, capability := range found.Capabilities {
		if capability == "ML-KEM" {
			t.Error("OpenSSL 3.2.2 has no ML-KEM")
		}
	}
	// A path that cannot be read is an error, not a guess.
	if _, ok, _ := IdentifyRunning("/usr/lib64/libcrypto.so.3", filepath.Join(dir, "missing")); ok {
		t.Error("identified a file that is not there")
	}
}

// OpenSSH for Windows ships libcrypto.dll alone: it can make no TLS
// connection.
func TestLacksLibssl(t *testing.T) {
	dir := t.TempDir()
	alone := filepath.Join(dir, "libcrypto.dll")
	if !lacksLibssl(alone) {
		t.Error("libcrypto.dll with no libssl.dll")
	}
	if lacksLibssl(filepath.Join(dir, "libcrypto-3-x64.dll")) {
		t.Error("a versioned name is left as it is")
	}
	if err := os.WriteFile(filepath.Join(dir, "libssl.dll"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if lacksLibssl(alone) {
		t.Error("libssl.dll is beside it")
	}
}
