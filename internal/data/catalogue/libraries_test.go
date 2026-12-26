package catalogue

import (
	"slices"
	"strings"
	"testing"
)

func TestLibrariesByVersion(t *testing.T) {
	looked := []string{MLKEM}
	tests := []struct {
		name, version string
		found         []string // of ML-KEM, which was looked for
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
		{"GnuTLS", "3.8.7", looked, "TLS 1.3", "GnuTLS-3.6.5-to-3.8.7"},
		{"GnuTLS", "3.8.9", nil, "TLS 1.3", "GnuTLS-without-ML-KEM"},         // Debian 13
		{"GnuTLS", "3.8.10", looked, "TLS 1.3,ML-KEM", "GnuTLS-with-ML-KEM"}, // RHEL 9 and 10
		{"NSS", "3.101", nil, "", "NSS-3.104-or-older"},                      // two-part version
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
		can := Of(Evidence{Name: test.name, Version: test.version, LookedFor: looked, FoundInFile: test.found})
		if strings.Join(can.Capabilities, ",") != test.capabilities || strings.Join(can.Primitives, ",") != test.primitives {
			t.Errorf("%s %s: %v %v", test.name, test.version, can.Capabilities, can.Primitives)
		}
	}
}

// The libraries whose file tells: one that was not asked says nothing, one
// that was asked in vain has none, and the version plays no part.
func TestLibrariesByFile(t *testing.T) {
	for _, test := range []struct{ name, found, without, with string }{
		{"Mbed TLS", MLKEM, "MbedTLS-without-post-quantum", "MbedTLS-with-post-quantum"},
		{"Mbed TLS", MLDSA, "MbedTLS-without-post-quantum", "MbedTLS-with-post-quantum"},
		{"Botan", MLKEM, "Botan-without-ML-KEM", "Botan-with-ML-KEM"},
		{"wolfSSL", MLKEM, "wolfSSL-without-ML-KEM", "wolfSSL-with-ML-KEM"},
		{"BoringSSL", MLKEM, "BoringSSL-without-ML-KEM", "BoringSSL-with-ML-KEM"},
		{"PuTTY", SNTRUP761, SSHClientNoPQ, SSHClientPQ},
		{Dropbear, MLKEM, SSHServerNoPQ, SSHServerPQ},
		{DropbearClient, MLKEM, SSHClientNoPQ, SSHClientPQ},
	} {
		if !ByFile(test.name) || !slices.Contains(InFile(test.name), test.found) {
			t.Errorf("%s is not judged by %s in its file", test.name, test.found)
		}
		if can := Of(Evidence{Name: test.name}); len(can.Primitives) != 0 {
			t.Errorf("%s, not asked: %v", test.name, can)
		}
		asked := Evidence{Name: test.name, LookedFor: InFile(test.name)}
		if can := Of(asked); !slices.Equal(can.Primitives, []string{test.without}) || can.Can(test.found) {
			t.Errorf("%s without: %v", test.name, can)
		}
		asked.FoundInFile = []string{test.found}
		if can := Of(asked); !slices.Equal(can.Primitives, []string{test.with}) || !can.Can(test.found) {
			t.Errorf("%s with: %v", test.name, can)
		}
	}
}

func TestRustls(t *testing.T) {
	for _, test := range []struct {
		version string
		with    []string
		want    string
	}{
		{"0.23.42", []string{"aws-lc-rs 1.17.1"}, "rustls-with-ML-KEM"},
		{"0.23.42", []string{"ring 0.17.14"}, "rustls-without-ML-KEM"},
		{"0.21.0", []string{"aws-lc-rs 1.0.0"}, "rustls-without-ML-KEM"},
		{"0.23.10", []string{"aws-lc-rs 1.9.0", "rustls-post-quantum 0.1.0"}, "rustls-with-ML-KEM"},
		{"0.23.42", []string{"aws-lc-rs 1.17.1", "ring 0.17.14"}, ""},
		{"0.23.42", nil, ""},
	} {
		can := Of(Evidence{Name: Rustls, Version: test.version, BuiltWith: test.with})
		if got := strings.Join(can.Primitives, ","); got != test.want || can.Can(MLKEM) != (test.want == "rustls-with-ML-KEM") {
			t.Errorf("%s %v: %v", test.version, test.with, can)
		}
	}
}

// Windows' own ssh.exe got the key exchanges later than other builds.
func TestOpenSSHClient(t *testing.T) {
	for _, test := range []struct {
		version string
		windows bool
		want    string
	}{
		{"8.9", false, ""}, {"9.0", false, SNTRUP761}, {"10.6", false, "ML-KEM,sntrup761"},
		{"9.5", true, ""}, {"10.0", true, "ML-KEM,sntrup761"},
	} {
		seen := Evidence{Name: OpenSSH, Version: test.version}
		if test.windows {
			seen.BuiltWith = []string{OpenSSHForWindows}
		}
		can := Of(seen)
		if got := strings.Join(can.Capabilities, ","); got != test.want || (can.Primitives[0] == SSHClientPQ) != (test.want != "") {
			t.Errorf("%+v: %v", test, can)
		}
	}
}

// An algorithm nobody looked for is open, unless the version rules it out.
func TestUndecided(t *testing.T) {
	for _, test := range []struct {
		seen Evidence
		want bool
	}{
		{Evidence{Name: "GnuTLS", Version: "3.8.10"}, true},
		{Evidence{Name: "GnuTLS", Version: "3.8.10", LookedFor: []string{MLKEM}}, false},
		{Evidence{Name: "GnuTLS", Version: "3.7.1"}, false},
		{Evidence{Name: "wolfSSL"}, true},
		{Evidence{Name: "OpenSSL", Version: "3.0.1"}, false},
		{Evidence{Name: "unknown"}, false},
	} {
		if got := test.seen.Undecided(MLKEM); got != test.want {
			t.Errorf("%+v: %v", test.seen, got)
		}
	}
}

func TestSince(t *testing.T) {
	for name, want := range map[string]string{"OpenSSL": "3.5", "GnuTLS": "3.8.8", "NSS": "3.105", "libssh": "0.12", "strongSwan": "6.0", "Botan": "", "unknown": ""} {
		if got := Since(name, MLKEM); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// Whatever a file or an old record says, the rules give an answer.
func FuzzOf(f *testing.F) {
	f.Add("OpenSSL", "3.5.0", "ML-KEM", "ring 0.17")
	f.Add("rustls", "", "", "aws-lc-rs")
	f.Fuzz(func(t *testing.T, name, version, found, with string) {
		can := Of(Evidence{Name: name, Version: version, LookedFor: []string{found}, FoundInFile: []string{found}, BuiltWith: []string{with}})
		if can.Capabilities == nil || can.Primitives == nil {
			t.Errorf("%q %q: a list is nil", name, version)
		}
		Java(JavaEvidence{Vendor: name, Version: version})
		if minor, known := GoVersion(version); known {
			GoTLS(minor, map[string]string{with: found})
		}
	})
}
