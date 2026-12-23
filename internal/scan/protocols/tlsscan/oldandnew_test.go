package tlsscan

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestOldServerInFull checks everything the scan reports of an old server
// that goes by its own order.
func TestOldServerInFull(t *testing.T) {
	t.Parallel()
	report := oldServer(t).scan(t)

	versions := []string{}
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			versions = append(versions, version.Version)
		}
	}
	slices.Sort(versions)
	same(t, "versions", versions, "TLS 1.0", "TLS 1.2")

	// The newest version is listed first, each in the server's order.
	if len(report.CipherSuites) != 2 || report.CipherSuites[0].Version != "TLS 1.2" || report.CipherSuites[1].Version != "TLS 1.0" {
		t.Fatalf("listings: %+v", report.CipherSuites)
	}
	for _, version := range []string{"TLS 1.2", "TLS 1.0"} {
		names, preference := suiteNames(report, version)
		same(t, version+" suites", names, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA")
		if preference != tlsreport.PreferenceServer {
			t.Errorf("%s preference = %q", version, preference)
		}
	}

	exchange := report.KeyExchange
	if !exchange.LegacyRSAKeyTransport {
		t.Error("RSA key transport not reported")
	}
	if len(exchange.LegacyDHEGroups) != 1 || exchange.LegacyDHEGroups[0].Bits != 1024 {
		t.Errorf("DHE groups = %+v, want one of 1024 bits", exchange.LegacyDHEGroups)
	}
	same(t, "curves", groupNames(exchange.LegacyECDHECurves), "secp384r1 (P-384)", "secp256r1 (P-256)")
	if exchange.LegacyECDHECurvesPreference != tlsreport.PreferenceServer {
		t.Errorf("curves preference = %q", exchange.LegacyECDHECurvesPreference)
	}

	// The key that signs is on P-384, whatever the scheme's name says.
	if schemes := schemeNames(report.SignatureSchemes.TLS12); len(schemes) != 2 || !strings.Contains(schemes[0]+schemes[1], "P-384 key") {
		t.Errorf("TLS 1.2 schemes = %q", schemes)
	}
	if len(report.SignatureSchemes.TLS13) != 0 || len(exchange.TLS13Groups) != 0 {
		t.Error("TLS 1.3 details reported for a server without it")
	}

	features := report.SessionFeatures
	if features == nil {
		t.Fatal("no session features")
	}
	if features.TestedWith != "TLS 1.2" || features.Compression != compressionName(1) {
		t.Errorf("tested with %q, compression %q", features.TestedWith, features.Compression)
	}
	for name, got := range map[string]*bool{
		"extended master secret": features.ExtendedMasterSecret, "secure renegotiation": features.SecureRenegotiation,
		"tickets": features.SessionTickets, "encrypt-then-MAC": features.EncryptThenMAC,
	} {
		if got == nil || !*got {
			t.Errorf("%s not reported", name)
		}
	}

	// One certificate, seen in several handshakes, though no handshake with
	// this server can finish.
	if len(report.Certificates) != 1 || report.Certificates[0].PublicKey.Algorithm != "ECDSA" {
		t.Fatalf("certificates: %+v", report.Certificates)
	}
	seen := report.Certificates[0].SeenDuring
	if len(seen) < 3 || !slices.IsSorted(seen) || len(slices.Compact(slices.Clone(seen))) != len(seen) {
		t.Errorf("seen during %q: want each handshake once, sorted", seen)
	}
	if !hasProblem(report, "standard TLS connection failed: ") || slices.Contains(report.Incomplete, coverage.CertificateNotRead) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
}

// TestServerThatFollowsTheClient: the same servers, going by the client's
// order. The lists of groups are then in Clavesight's usual order.
func TestServerThatFollowsTheClient(t *testing.T) {
	t.Parallel()
	old := oldServer(t)
	old.clientOrder = true
	report := old.scan(t)
	if _, preference := suiteNames(report, "TLS 1.2"); preference != tlsreport.PreferenceClient {
		t.Errorf("suites preference = %q", preference)
	}
	if got := report.KeyExchange.LegacyECDHECurvesPreference; got != tlsreport.PreferenceClient {
		t.Errorf("curves preference = %q", got)
	}
	same(t, "curves", groupNames(report.KeyExchange.LegacyECDHECurves), "secp256r1 (P-256)", "secp384r1 (P-384)")

	modern := modernServer()
	modern.clientOrder = true
	report = modern.scan(t)
	if _, preference := suiteNames(report, "TLS 1.3"); preference != tlsreport.PreferenceClient {
		t.Errorf("TLS 1.3 suites preference = %q", preference)
	}
	if got := report.KeyExchange.TLS13GroupsPreference; got != tlsreport.PreferenceClient {
		t.Errorf("groups preference = %q", got)
	}
}

// TestModernServerInFull: TLS 1.3 only, by the server's own order.
func TestModernServerInFull(t *testing.T) {
	t.Parallel()
	report := modernServer().scan(t)
	names, preference := suiteNames(report, "TLS 1.3")
	same(t, "suites", names, "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256")
	if preference != tlsreport.PreferenceServer || report.KeyExchange.TLS13GroupsPreference != tlsreport.PreferenceServer {
		t.Errorf("preferences %q and %q", preference, report.KeyExchange.TLS13GroupsPreference)
	}
	same(t, "groups", groupNames(report.KeyExchange.TLS13Groups), "secp384r1 (P-384)", "X25519MLKEM768", "x25519")
	same(t, "schemes", schemeNames(report.SignatureSchemes.TLS13), "ed25519", "ecdsa_secp256r1_sha256")
	if report.KeyExchange.LegacyRSAKeyTransport || len(report.KeyExchange.LegacyECDHECurves) != 0 {
		t.Error("older key exchange reported for a TLS 1.3 server")
	}
	// Its certificate is encrypted, and its handshakes cannot be finished.
	if !slices.Contains(report.Incomplete, coverage.CertificateNotRead) || !hasProblem(report, "so no certificate is included") {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
}

// TestServersThatAnswerWrongly: a reply that breaks the rules ends that part
// of the scan, with the reason where there is one to give, and never goes on
// for ever.
func TestServersThatAnswerWrongly(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		modern  bool
		alter   func(*helloReply)
		problem string
	}{
		{"suite not offered", false, func(r *helloReply) { r.suite = 0x0033 }, "TLS 1.2: server picked cipher suite 0x0033, which was not offered"},
		{"unknown suite", false, func(r *helloReply) { r.suite = 0xFFF0 }, "TLS 1.2: server picked cipher suite 0xFFF0, which was not offered"},
		{"unknown TLS 1.3 suite", true, func(r *helloReply) { r.suite = 0x13F0 }, "TLS 1.3: server picked cipher suite 0x13F0, which was not offered"},
		{"always the same TLS 1.3 suite", true, func(r *helloReply) { r.suite = 0x1301 }, "TLS 1.3: server picked cipher suite 0x1301, which was not offered"},
		{"group not offered", true, func(r *helloReply) {
			if r.retry {
				r.group = 0x9999
			}
		}, "TLS 1.3: server asked for group 0x9999, which was not offered"},
		{"broken certificate", false, func(r *helloReply) { r.chain = [][]byte{{1, 2, 3}} }, "could not read a certificate: "},
		{"unnamed curve", false, func(r *helloReply) {
			if len(r.keyExchange) > 0 && r.keyExchange[0] == 3 {
				r.keyExchange[0] = 1
			}
		}, "server used an unnamed (explicit) curve"},
		{"key exchange cut short", false, func(r *helloReply) {
			if r.keyExchange != nil {
				r.keyExchange = r.keyExchange[:2]
			}
		}, "could not read the server's ServerKeyExchange message"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := oldServer(t)
			if test.modern {
				server = modernServer()
			}
			server.alter = test.alter
			if report := server.scan(t); !hasProblem(report, test.problem) {
				t.Errorf("problems %q\nwant %q", report.Problems, test.problem)
			}
		})
	}
}

// TestServerAnsweringWithAnotherVersion: a server that answers TLS 1.0 to
// every offer supports only that.
func TestServerAnsweringWithAnotherVersion(t *testing.T) {
	t.Parallel()
	server := oldServer(t)
	server.versions = tlsreport.AllVersions
	server.suites13, server.groups = server.suites, server.curves
	server.alter = func(r *helloReply) { r.version = tlsreport.VersionTLS10 }
	for _, version := range server.scan(t).ProtocolVersions {
		if version.Supported != (version.Version == "TLS 1.0") {
			t.Errorf("%s supported = %v", version.Version, version.Supported)
		}
	}
}

// TestCurvesHiddenBehindTheCertificate: a server that prefers its
// certificate's curve and refuses offers without it (as OpenSSL does) cannot
// be made to name the others, and the report says so.
func TestCurvesHiddenBehindTheCertificate(t *testing.T) {
	t.Parallel()
	for _, insists := range []bool{true, false} {
		server := oldServer(t)
		if insists {
			server.alter = func(r *helloReply) {
				if !slices.Contains(r.offer.groups, 0x0018) {
					r.version = tlsreport.VersionTLS11 // not what was asked for, so no answer
				}
			}
		}
		report := server.scan(t)
		if noted := slices.Contains(report.Notes, curvesHiddenNote); noted != insists {
			t.Errorf("insists %v: noted %v", insists, noted)
		}
		if got := len(report.KeyExchange.LegacyECDHECurves); (got == 1) != insists {
			t.Errorf("insists %v: %d curves", insists, got)
		}
	}
}
