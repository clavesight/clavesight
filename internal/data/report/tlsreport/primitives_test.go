package tlsreport

import (
	"slices"
	"strings"
	"testing"
)

// TestCipherSuitePrimitives has one suite for each way of agreeing a key and
// each kind of cipher.
func TestCipherSuitePrimitives(t *testing.T) {
	for name, want := range map[string]string{
		"TLS_RSA_WITH_AES_128_CBC_SHA":                "RSA-key-transport RSA AES-128 CBC HMAC-SHA-1",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":     "ECDHE ECDSA AES-256 GCM SHA-384",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "ECDHE RSA ChaCha20-Poly1305 SHA-256",
		"TLS_DHE_DSS_WITH_AES_128_CBC_SHA":            "DHE DSA AES-128 CBC HMAC-SHA-1",
		"TLS_ECDH_anon_WITH_AES_128_CBC_SHA":          "ECDHE anonymous AES-128 CBC HMAC-SHA-1",
		"TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256": "ECDHE PSK ChaCha20-Poly1305 SHA-256",
		"TLS_DHE_PSK_WITH_AES_128_GCM_SHA256":         "DHE PSK AES-128 GCM SHA-256",
		"TLS_PSK_WITH_AES_128_CCM_8":                  "PSK AES-128 CCM-8",
		"TLS_AES_128_GCM_SHA256":                      "AES-128 GCM SHA-256",
		"TLS_CHACHA20_POLY1305_SHA256":                "ChaCha20-Poly1305 SHA-256",
		"TLS_RSA_WITH_NULL_SHA256":                    "RSA-key-transport RSA NULL-cipher SHA-256",
		"TLS_RSA_WITH_RC4_128_MD5":                    "RSA-key-transport RSA RC4 HMAC-MD5",
	} {
		_, _, primitives, found := CipherSuiteByName(name)
		if !found || strings.Join(slices.Compact(primitives), " ") != want {
			t.Errorf("%s: %q %v, want %q", name, primitives, found, want)
		}
	}
	// Every suite has its key exchange, its cipher and, before TLS 1.3, who it
	// is signed by; those for export say so.
	for _, list := range [][]CipherSuiteInfo{LegacyCipherSuites, PSKCipherSuites} {
		for _, suite := range list {
			primitives := CipherSuitePrimitives(suite)
			if len(primitives) < 4 && !strings.Contains(suite.Name, "CCM") && !strings.Contains(suite.Name, "PSK") && !strings.Contains(suite.Name, "NULL") {
				t.Errorf("%s: only %q", suite.Name, primitives)
			}
			if strings.Contains(suite.Name, "EXPORT") != slices.Contains(primitives, "EXPORT") {
				t.Errorf("%s: %q", suite.Name, primitives)
			}
			if strings.HasPrefix(suite.Name, "TLS_DHE_") && !slices.Contains(primitives, "DHE") {
				t.Errorf("%s: %q", suite.Name, primitives)
			}
			if got, found := FindLegacyCipherSuite(suite.ID); found && got.ID != suite.ID {
				t.Errorf("%s found as %s", suite.Name, got.Name)
			}
		}
	}
}

func TestOfferRank(t *testing.T) {
	for _, test := range []struct {
		name, exchange string
		want           int
	}{
		{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE", 0},
		{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", 0},
		{"TLS_DHE_RSA_WITH_AES_128_CCM", "DHE", 11},
		{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE", 101},
		{"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE", 100},
		{"TLS_RSA_WITH_AES_256_CBC_SHA", "RSA", 220},
		{"TLS_RSA_WITH_RC4_128_MD5", "RSA", 1221},
	} {
		if got := OfferRank(CipherSuiteInfo{Name: test.name, KeyExchange: test.exchange}); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}
}

// TestTLS12Schemes checks that a scheme named after a curve does not claim that
// curve in TLS 1.2.
func TestTLS12Schemes(t *testing.T) {
	scheme := func(id uint16) SignatureSchemeInfo {
		for _, s := range SignatureSchemes {
			if s.ID == id {
				return s
			}
		}
		t.Fatalf("no scheme %x", id)
		return SignatureSchemeInfo{}
	}
	for _, test := range []struct {
		id                      uint16
		curve, name, primitives string
	}{
		{0x0403, "", "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)", "ECDSA SHA-256"},
		{0x0403, "P-384", "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)", "ECDSA P-384 SHA-256"},
		{0x0804, "P-384", "rsa_pss_rsae_sha256", strings.Join(scheme(0x0804).Primitives, " ")},
	} {
		got := DescribeTLS12Scheme(scheme(test.id), test.curve)
		if got.Name != test.name || strings.Join(got.Primitives, " ") != test.primitives || got.ID != HexID(test.id) {
			t.Errorf("%+v", got)
		}
	}
	if got := strings.Join(scheme(0x0403).Primitives, " "); got != "ECDSA P-256 SHA-256" {
		t.Errorf("the table itself was changed: %s", got)
	}
}

// TestNumbers checks that what is offered is everything in the tables.
func TestNumbers(t *testing.T) {
	if got := TLS13CipherSuiteIDs(); len(got) != len(TLS13CipherSuites) || got[0] != TLS13CipherSuites[0].ID {
		t.Errorf("suites: %x", got)
	}
	if got := GroupIDs(TLS13Groups); len(got) != len(TLS13Groups) || got[0] != TLS13Groups[0].ID {
		t.Errorf("groups: %x", got)
	}
	if got := SignatureSchemeIDs(); len(got) != len(SignatureSchemes) || got[0] != SignatureSchemes[0].ID {
		t.Errorf("schemes: %x", got)
	}
	for bits, want := range map[int]string{512: "FFDH-below-768", 767: "FFDH-below-768", 768: "FFDH-768", 1023: "FFDH-768", 2050: "FFDH-2048", 9000: "FFDH-8192"} {
		if got := FFDHPrimitive(bits); got != want {
			t.Errorf("%d bits: %s, want %s", bits, got, want)
		}
	}
	names := AllAlgorithmNames()
	for _, name := range []string{"TLS 1.2", "DTLS 1.3", "mldsa65", "X25519MLKEM768", "TLS_AES_128_GCM_SHA256"} {
		if !slices.Contains(names, name) {
			t.Errorf("%s is not in the names", name)
		}
	}
	all := AllPrimitives()
	for _, primitive := range []string{"SSL-3.0", "TLS-1.0", "EXPORT", "3DES", "PSK", "ML-DSA-65", "FFDH-below-768"} {
		if !slices.Contains(all, primitive) {
			t.Errorf("%s is not in the building blocks", primitive)
		}
	}
}

func TestVersionLimits(t *testing.T) {
	for _, test := range []struct{ lowest, highest, want string }{
		{"", "TLSv1.2", "TLS 1.0,TLS 1.1,TLS 1.2"},
		{"TLSv1.3", "", "TLS 1.3"},
		{"TLSv1.3", "TLSv1.2", ""},
		{"SSLv3", "nonsense", "TLS 1.0,TLS 1.1,TLS 1.2,TLS 1.3"},
	} {
		if names, _ := VersionsBetween(test.lowest, test.highest); strings.Join(names, ",") != test.want {
			t.Errorf("%q to %q: %q", test.lowest, test.highest, names)
		}
	}
}

func TestChainAndGroups(t *testing.T) {
	root, other := ChainCertReport{Subject: "CN=A", Issuer: "CN=A"}, ChainCertReport{Subject: "CN=A", Issuer: "CN=B"}
	if root.KeyPart() != PartRootKey || other.KeyPart() != PartIntermediateKey {
		t.Errorf("judged as %s and %s", root.KeyPart(), other.KeyPart())
	}
	for kind, want := range map[string]bool{groupHybridPQ: true, groupPostQuantum: true, "elliptic curve": false} {
		if got := (GroupReport{Type: kind}).IsPostQuantum(); got != want {
			t.Errorf("%s: %v", kind, got)
		}
	}
}
