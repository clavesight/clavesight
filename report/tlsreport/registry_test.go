package tlsreport

import (
	"strings"
	"testing"
)

// TestOfferedBestFirst: the suites and groups are offered the way a careful
// client would offer them, best first, because a server that follows the
// client's order then shows what such a client is given.
func TestOfferedBestFirst(t *testing.T) {
	position := func(names []string, name string) int {
		for i, n := range names {
			if n == name {
				return i
			}
		}
		t.Fatalf("%s is not in the list", name)
		return -1
	}

	suites := []string{}
	for _, suite := range LegacyCipherSuites {
		suites = append(suites, suite.Name)
	}
	if !strings.Contains(suites[0], "ECDHE") || !strings.Contains(suites[0], "GCM") && !strings.Contains(suites[0], "CHACHA20") {
		t.Errorf("the first suite offered is %s, want ECDHE with authenticated encryption", suites[0])
	}
	// Weak suites after every sound one, forward secrecy before key transport.
	lastSound := 0
	for i, suite := range LegacyCipherSuites {
		if OfferRank(suite) < 1000 {
			lastSound = i
		}
	}
	for _, weak := range []string{"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"} {
		if position(suites, weak) <= lastSound {
			t.Errorf("%s is offered before a sound suite", weak)
		}
	}
	if position(suites, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") > position(suites, "TLS_RSA_WITH_AES_256_GCM_SHA384") {
		t.Error("an ECDHE suite is offered after the same suite with key transport")
	}
	if position(suites, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") > position(suites, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") {
		t.Error("AES-128 is offered before AES-256")
	}
	if position(suites, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") > position(suites, "TLS_RSA_WITH_AES_256_GCM_SHA384") {
		t.Error("a suite with no forward secrecy is offered before one with it, because of its key size")
	}

	tls13 := []string{}
	for _, suite := range TLS13CipherSuites {
		tls13 = append(tls13, suite.Name)
	}
	if tls13[0] != "TLS_AES_256_GCM_SHA384" || position(tls13, "TLS_AES_128_GCM_SHA256") < position(tls13, "TLS_CHACHA20_POLY1305_SHA256") {
		t.Errorf("TLS 1.3 suites are offered in the order %v, want AES-256, ChaCha20, then AES-128", tls13)
	}

	groups := []string{}
	for _, group := range TLS13Groups {
		groups = append(groups, group.Name)
	}
	if groups[0] != "X25519MLKEM768" || position(groups, "X25519Kyber768Draft00") < position(groups, "x25519") ||
		position(groups, "ffdhe2048") < position(groups, "secp521r1 (P-521)") {
		t.Errorf("TLS 1.3 groups are offered in the order %v, want post-quantum, then sound classical, then weak", groups)
	}
}
