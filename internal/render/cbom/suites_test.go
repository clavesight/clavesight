package cbom

import (
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestSuiteAlgorithms checks which algorithm components each kind of
// cipher suite points at, using the scanner's own primitives for real
// suite names.
func TestSuiteAlgorithms(t *testing.T) {
	cases := []struct {
		suite string
		want  []string // bom-refs, in order
	}{
		{"TLS_AES_128_GCM_SHA256", []string{"algorithm:tls-cipher:AES-128-GCM", "algorithm:tls-kdf:HKDF-SHA-256"}},
		{"TLS_CHACHA20_POLY1305_SHA256", []string{"algorithm:tls-cipher:ChaCha20-Poly1305", "algorithm:tls-kdf:HKDF-SHA-256"}},
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", []string{"algorithm:tls-cipher:AES-256-GCM", "algorithm:tls-kdf:TLS-PRF-SHA-384"}},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", []string{"algorithm:tls-cipher:AES-128-CBC", "algorithm:tls-mac:HMAC-SHA-1"}},
		{"TLS_RSA_WITH_AES_128_CBC_SHA256", []string{"algorithm:tls-cipher:AES-128-CBC", "algorithm:tls-mac:HMAC-SHA-256", "algorithm:RSA key transport"}},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", []string{"algorithm:tls-cipher:3DES-CBC", "algorithm:tls-mac:HMAC-SHA-1", "algorithm:RSA key transport"}},
		{"TLS_RSA_WITH_RC4_128_MD5", []string{"algorithm:tls-cipher:RC4", "algorithm:tls-mac:HMAC-MD5", "algorithm:RSA key transport"}},
		// The name gives no hash, so without a version only the cipher.
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CCM", []string{"algorithm:tls-cipher:AES-128-CCM"}},
		{"TLS_AES_128_CCM_8_SHA256", []string{"algorithm:tls-cipher:AES-128-CCM-8", "algorithm:tls-kdf:HKDF-SHA-256"}},
	}
	b := newBuilder(list.All(), time.Now(), &Component{Type: "application", Name: "test"})
	for _, c := range cases {
		_, _, primitives, found := tlsreport.CipherSuiteByName(c.suite)
		if !found {
			t.Fatalf("%s is not in the scanner's tables", c.suite)
		}
		got := b.addSuiteAlgorithms(c.suite, "", primitives)
		if strings.Join(got, ", ") != strings.Join(c.want, ", ") {
			t.Errorf("%s: got %v, want %v", c.suite, got, c.want)
		}
	}

	// Each component says what it is in CycloneDX's terms.
	want := map[string]string{
		"algorithm:tls-cipher:AES-128-GCM":       "ae",
		"algorithm:tls-cipher:AES-128-CBC":       "block-cipher",
		"algorithm:tls-cipher:RC4":               "stream-cipher",
		"algorithm:tls-cipher:ChaCha20-Poly1305": "ae",
		"algorithm:tls-mac:HMAC-SHA-1":           "mac",
		"algorithm:tls-kdf:HKDF-SHA-256":         "kdf",
		"algorithm:RSA key transport":            "pke",
	}
	for ref, primitive := range want {
		position, found := b.index[ref]
		if !found {
			t.Errorf("%s was not added", ref)
			continue
		}
		if got := b.bom.Components[position].CryptoProperties.AlgorithmProperties.Primitive; got != primitive {
			t.Errorf("%s: primitive %q, want %q", ref, got, primitive)
		}
	}
	if p := b.bom.Components[b.index["algorithm:tls-cipher:AES-128-CBC"]].CryptoProperties.AlgorithmProperties; p.Mode != "cbc" || p.ParameterSetIdentifier != "128" {
		t.Errorf("AES-128-CBC mode %q and parameter set %q, want cbc and 128", p.Mode, p.ParameterSetIdentifier)
	}
}

// The groups and signature schemes of a suite are those that it can be used with.
func TestNegotiated(t *testing.T) {
	groups := []tlsreport.GroupReport{{Name: "x25519"}, {Name: "secp256r1 (P-256)"}}
	schemes := []tlsreport.SchemeReport{{Name: "ed25519", Primitives: []string{"Ed25519"}}, {Name: "ecdsa_sha1 (legacy)", Primitives: []string{"ECDSA", "SHA-1"}},
		{Name: "rsa_pss_rsae_sha256", Primitives: []string{"RSA", "RSA-PSS", "SHA-256"}}, {Name: "dsa_sha1 (legacy)", Primitives: []string{"DSA", "SHA-1"}}}
	for name, want := range map[string][2]string{
		"TLS_AES_128_GCM_SHA256":                  {"x25519 secp256r1", "ed25519 ecdsa_sha1 rsa_pss_rsae_sha256 dsa_sha1"},
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": {"x25519 secp256r1", "ed25519 ecdsa_sha1"},
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":   {"x25519 secp256r1", "rsa_pss_rsae_sha256"},
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA":        {"", "rsa_pss_rsae_sha256"},
		"TLS_DHE_DSS_WITH_AES_128_CBC_SHA":        {"", "dsa_sha1"},
		"TLS_RSA_WITH_AES_128_CBC_SHA":            {"", ""},
		"TLS_ECDH_anon_WITH_AES_128_CBC_SHA":      {"x25519 secp256r1", ""},
	} {
		suite := CipherSuite{Name: name}
		suite.addNegotiated(groups, schemes)
		if got := [2]string{strings.Join(suite.TLSGroups, " "), strings.Join(suite.TLSSignatureSchemes, " ")}; got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// How a suite's keys are derived, where its name does not say, depends on the version.
func TestImpliedPRF(t *testing.T) {
	for _, c := range []struct{ suite, version, want string }{
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS 1.0", "TLS-PRF-MD5-SHA-1"},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS 1.1", "TLS-PRF-MD5-SHA-1"},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "DTLS 1.0", "TLS-PRF-MD5-SHA-1"},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS 1.2", "TLS-PRF-SHA-256"},
		{"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "TLS 1.2", "TLS-PRF-SHA-384"},
		{"TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "DTLS 1.2", "TLS-PRF-SHA-256"},
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS 1.2", "TLS-PRF-SHA-384"},
		{"TLS_AES_128_GCM_SHA256", "TLS 1.3", "HKDF-SHA-256"},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "SSL 3.0", ""},
	} {
		_, _, primitives, found := tlsreport.CipherSuiteByName(c.suite)
		if !found {
			t.Fatalf("%s is not in the scanner's tables", c.suite)
		}
		b := newBuilder(list.All(), time.Now(), &Component{Type: "application", Name: "test"})
		got := []string{}
		for _, ref := range b.addSuiteAlgorithms(c.suite, c.version, primitives) {
			if name, is := strings.CutPrefix(ref, "algorithm:tls-kdf:"); is {
				got = append(got, name)
			}
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s in %s: %v, want %q", c.suite, c.version, got, c.want)
		}
	}
}
