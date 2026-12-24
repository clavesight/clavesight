package java

import (
	"strings"
	"testing"
)

// What each way of writing a refusal does to the check it is for.
func TestRunChecks(t *testing.T) {
	const (
		rsaKex, anonymous, dh      = "RSA key exchange (TLS_RSA_* cipher suites)", "Anonymous key exchange", "Diffie-Hellman groups under 2048 bits"
		handshake, chains          = "SHA-1 handshake signatures", "SHA-1 certificate signatures"
		rsaKeys, ecKeys, md5Chains = "RSA certificate keys under 2048 bits", "EC certificate keys under 256 bits", "MD5 certificate signatures"
	)
	for _, test := range []struct {
		check, tls, chains string
		status, detail     string
	}{
		{rsaKex, "TLS_RSA_*", "", Disabled, ""},
		{rsaKex, "TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_CBC_SHA", "", PartlyDisabled, "TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_CBC_SHA"},
		{rsaKex, "RSA keySize < 2048", "", Allowed, ""},
		{anonymous, "anon", "", Disabled, ""},
		{anonymous, "DH_anon, ECDH_anon", "", Disabled, ""},
		{anonymous, "DH_anon", "", Allowed, ""},
		{anonymous, "ECDH_anon", "", Allowed, ""},
		{dh, "DH keySize < 2048", "", Disabled, ""},
		{dh, "DH keySize <= 2047", "", Disabled, ""},
		{dh, "DH keySize < 2047", "", Allowed, "only keys under 2047 bits"},
		{dh, "DH keySize < 1024, DH keySize < 2048, DH keySize < 512", "", Disabled, ""},
		{dh, "dh", "", Disabled, ""},
		{dh, "DH usage TLSServer, EC keySize < 4096", "", Allowed, ""},
		{handshake, "SHA1", "", Disabled, ""},
		{handshake, "SHA1 usage HandshakeSignature", "", Disabled, ""},
		{handshake, "SHA1 usage TLSServer", "", Allowed, ""},
		{handshake, "rsa_pkcs1_sha1 usage HandshakeSignature, ecdsa_sha1 usage HandshakeSignature", "", Disabled, ""},
		{handshake, "SHA1withRSA, SHA1withECDSA", "", Disabled, ""},
		{handshake, "SHA1withRSA", "", Allowed, ""},
		{handshake, "SHA1withECDSA", "", Allowed, ""},
		{chains, "SHA1", "", Allowed, ""}, // the other setting
		{chains, "", "SHA1", Disabled, ""},
		{chains, "", "SHA1withRSA, SHA1withECDSA", Disabled, ""},
		{chains, "", "SHA1withRSA", Allowed, ""},
		{chains, "", "SHA1withECDSA", Allowed, ""},
		{chains, "", "SHA1 jdkCA & usage TLSServer, MD5 usage X, SHA1 denyAfter 2019-01-01", PartlyDisabled, "refused only for: SHA1 jdkCA & usage TLSServer; SHA1 denyAfter 2019-01-01"},
		{md5Chains, "", "MD5withRSA", Disabled, ""},
		{rsaKeys, "", "RSA keySize < 1024", Allowed, "only keys under 1024 bits"},
		{ecKeys, "", "EC keySize < 256", Disabled, ""},
		{ecKeys, "", "RSA keySize < 2048", Allowed, ""},
	} {
		found := false
		for _, check := range runChecks(strings.Split(test.tls, ", "), strings.Split(test.chains, ", ")) {
			if check.Name != test.check {
				continue
			}
			found = true
			if check.Status != test.status || !strings.Contains(check.Detail, test.detail) || (test.detail == "") != (check.Detail == "") {
				t.Errorf("%s with %q, %q: %s (%s), want %s", test.check, test.tls, test.chains, check.Status, check.Detail, test.status)
			}
		}
		if !found {
			t.Errorf("no check %q", test.check)
		}
	}
}

// TestChecksRSASuitesByName: RHEL 10's crypto policy refuses RSA key
// exchange by naming each suite.
func TestChecksRSASuitesByName(t *testing.T) {
	for want, refused := range map[string][]string{
		Disabled:       append([]string{"TLSv1"}, javaRSASuites...),
		PartlyDisabled: {"TLS_RSA_WITH_AES_128_CBC_SHA"},
		Allowed:        {"TLSv1"},
	} {
		for _, check := range runChecks(refused, nil) {
			if check.Name == "RSA key exchange (TLS_RSA_* cipher suites)" && check.Status != want {
				t.Errorf("%q: %s, want %s", refused, check.Status, want)
			}
		}
	}
}

// What each entry of jdk.tls.disabledAlgorithms does to X25519MLKEM768, as
// Java 27 did it.
func TestHybridRefusal(t *testing.T) {
	const both = "X25519MLKEM768"
	for text, want := range map[string]string{
		"": "", "SSLv3, X25519": "", "XDH": "", "ML-KEM": "", "ML-KEM-768": "", "MLKEM768": "", "TLSv1.2": "",
		"X25519MLKEM768 usage TLSServer": "",
		"SSLv3, x25519mlkem768":          both, "KEM": both, "X25519MLKEM768, SSLv3": both,
		"TLSv1.3": "TLS 1.3, which X25519MLKEM768 needs",
	} {
		if got := hybridRefusal(strings.Split(text, ", ")); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Whatever a java.security file refuses, however odd, can be checked.
func FuzzChecks(f *testing.F) {
	f.Add("SSLv3,RSA keySize < 1024,SHA1 jdkCA & usage TLSServer")
	f.Add("DH keySize <= 99999999999999999999,,EC keySize <")
	f.Fuzz(func(t *testing.T, text string) {
		items := strings.Split(text, ",")
		for _, check := range runChecks(items, items) {
			if check.Status != Allowed && check.Status != PartlyDisabled && check.Status != Disabled {
				t.Errorf("%s: %q", check.Name, check.Status)
			}
		}
		hybridRefusal(items)
	})
}
