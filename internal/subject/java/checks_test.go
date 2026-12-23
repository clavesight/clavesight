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
		for _, check := range runChecks(splitList(test.tls), splitList(test.chains)) {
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

func TestInForce(t *testing.T) {
	for text, want := range map[string]string{
		`"a, b"`: "a|b", `"a, b`: `"a|b`, `a, b"`: `a|b"`, `"`: `"`, "a,, b  c ,": "a|b c",
		"a, INCLUDE more, b": "a|m|b", "include": "include", "include none, a": "a",
	} {
		if got := strings.Join(inForce(map[string]string{"x": text, "more": "m"}, "x"), "|"); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	// A list that includes itself comes to an end.
	if got := inForce(map[string]string{"x": "a, include x"}, "x"); len(got) == 0 || len(got) > 20 {
		t.Errorf("a list in itself: %q", got)
	}
}
