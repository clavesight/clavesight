package tlsscan

import (
	"crypto/tls"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestLaterRepliesGoWrong: a server that answers the versions and cipher
// suites well, then wrongly in one later list. What was found before that is
// kept, the reason is given where there is one, and the scan always ends.
func TestLaterRepliesGoWrong(t *testing.T) {
	t.Parallel()
	everySuite, everyScheme := len(tlsreport.LegacyCipherSuites), len(tlsreport.SignatureSchemeIDs())
	everyCurve := len(tlsreport.GroupIDs(tlsreport.LegacyCurves))
	// The second offer of a list, which has one entry fewer than the first.
	curves := func(o *clientOffer) bool {
		return offers12(o) && len(o.suites) < everySuite && len(o.groups) == everyCurve-1
	}
	schemes := func(o *clientOffer) bool { return offers12(o) && len(o.schemes) == everyScheme-1 }
	cut := func(r *helloReply) { r.keyExchange = r.keyExchange[:2] }
	broken := func(r *helloReply) { r.chain = [][]byte{{1, 2, 3}} }
	unread := "could not read the server's ServerKeyExchange message"

	for _, c := range []struct {
		name            string
		when            func(*clientOffer) bool
		alter           func(*helloReply)
		problem         string // "" for none
		curves, schemes int    // how many are found
	}{
		{"nothing wrong", func(*clientOffer) bool { return false }, nil, "", 2, 2},
		{"curves: key exchange cut short", curves, cut, unread, 1, 2},
		{"curves: no key exchange", curves, func(r *helloReply) { r.keyExchange = nil }, "", 1, 2},
		{"curves: another version", curves, func(r *helloReply) { r.version = tlsreport.VersionTLS11 }, "", 1, 2},
		{"curves: unknown suite", curves, func(r *helloReply) { r.suite = 0xFFF0 }, "", 1, 2},
		{"curves: one not offered", curves, func(r *helloReply) { r.keyExchange[1], r.keyExchange[2] = 0, 0x1D+0x40 }, "", 1, 2},
		{"schemes: key exchange cut short", schemes, cut, unread, 2, 1},
		{"schemes: no key exchange", schemes, func(r *helloReply) { r.keyExchange = nil }, "", 2, 1},
		{"schemes: another version", schemes, func(r *helloReply) { r.version = tlsreport.VersionTLS11 }, "", 2, 1},
		{"schemes: unknown suite", schemes, func(r *helloReply) { r.suite = 0xFFF0 }, "", 2, 1},
		{"schemes: one not offered", schemes, func(r *helloReply) {
			at := len(r.keyExchange) - 66 - 2 // before the signature and its length
			r.keyExchange[at], r.keyExchange[at+1] = 0x7F, 0x7F
		}, "", 2, 1},
		{"schemes: broken certificate", schemes, broken, "could not read a certificate: ", 2, 2},
		{"schemes: no certificate", schemes, func(r *helloReply) { r.chain = nil }, "", 2, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			server := oldServer(t)
			server.versions = []uint16{tlsreport.VersionTLS12}
			server.suites = []uint16{0xC02C, 0xC02B} // ECDHE only
			server.alter = func(r *helloReply) {
				if c.when(r.offer) {
					c.alter(r)
				}
			}
			report := server.scan(t)
			others := slices.DeleteFunc(slices.Clone(report.Problems), func(p string) bool { return strings.HasPrefix(p, "standard TLS connection failed") })
			if c.problem == "" && len(others) != 0 || c.problem != "" && (len(others) != 1 || !strings.Contains(others[0], c.problem)) {
				t.Errorf("problems %q, want %q", others, c.problem)
			}
			foundCurves, foundSchemes := groupNames(report.KeyExchange.LegacyECDHECurves), schemeNames(report.SignatureSchemes.TLS12)
			if len(foundCurves) != c.curves || len(foundSchemes) != c.schemes {
				t.Errorf("curves %q and schemes %q, want %d and %d", foundCurves, foundSchemes, c.curves, c.schemes)
			}
			if (report.KeyExchange.LegacyECDHECurvesPreference == "") != (c.curves < 2) {
				t.Errorf("curves preference %q", report.KeyExchange.LegacyECDHECurvesPreference)
			}
			if len(report.Certificates) != 1 {
				t.Errorf("%d certificates", len(report.Certificates))
			}
		})
	}
}

// TestOrderNotKnown: when the offer that would show whose order it is goes
// wrong, the report does not say, and the entries are in the usual order.
func TestOrderNotKnown(t *testing.T) {
	t.Parallel()
	reversed := func(o *clientOffer) bool {
		known := tlsreport.GroupIDs(tlsreport.LegacyCurves)
		slices.Reverse(known)
		return slices.Equal(o.groups, known)
	}
	for name, alter := range map[string]func(*helloReply){
		"another version": func(r *helloReply) { r.version = tlsreport.VersionTLS11 },
		"no key exchange": func(r *helloReply) { r.keyExchange = nil },
		"cut short":       func(r *helloReply) { r.keyExchange = r.keyExchange[:2] },
		"unknown suite":   func(r *helloReply) { r.suite = 0xFFF0 },
	} {
		server := oldServer(t)
		server.versions = []uint16{tlsreport.VersionTLS12}
		asked := false
		server.alter = func(r *helloReply) {
			if reversed(r.offer) {
				asked = true
				alter(r)
			}
		}
		report := server.scan(t)
		if got := report.KeyExchange.LegacyECDHECurvesPreference; !asked || got != "" {
			t.Errorf("%s: asked %v, preference %q", name, asked, got)
		}
		same(t, name, groupNames(report.KeyExchange.LegacyECDHECurves), "secp256r1 (P-256)", "secp384r1 (P-384)")
	}

	// The same for TLS 1.3's groups and suites.
	server := modernServer()
	server.versions = append(server.versions, tlsreport.VersionTLS12)
	groups, suites := tlsreport.GroupIDs(tlsreport.TLS13Groups), tlsreport.TLS13CipherSuiteIDs()
	slices.Reverse(groups)
	slices.Reverse(suites)
	server.instead = func(o *clientOffer) []byte {
		if slices.Equal(o.groups, groups) || slices.Equal(o.suites, suites) {
			return handshakeFailureAlert
		}
		return nil
	}
	report := server.scan(t)
	if _, preference := suiteNames(report, "TLS 1.3"); preference != "" || report.KeyExchange.TLS13GroupsPreference != "" {
		t.Errorf("TLS 1.3: preferences %q and %q", preference, report.KeyExchange.TLS13GroupsPreference)
	}
}

// TestWhereCertificatesCameFrom: from the ordinary connection, or from
// Clavesight's own handshake when Go's client cannot make one.
func TestWhereCertificatesCameFrom(t *testing.T) {
	t.Parallel()
	for _, goWorks := range []bool{true, false} {
		config := testServerConfig(t)
		config.MinVersion = tls.VersionTLS13
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// Go's client offers several versions; Clavesight's offers name one.
			if !goWorks && len(hello.SupportedVersions) > 1 {
				return nil, errors.New("not this client")
			}
			return nil, nil
		}
		address := startFlakyServer(t, config, 1<<30)
		report := (&Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
		if len(report.Certificates) != 1 {
			t.Fatalf("Go's client works %v: %d certificates, problems %q", goWorks, len(report.Certificates), report.Problems)
		}
		want := "standard connection (TLS 1.3)"
		if !goWorks {
			want = "TLS 1.3 handshake read by Clavesight"
		}
		same(t, "seen during", report.Certificates[0].SeenDuring, want)
		if hasNote(report, "Clavesight's own TLS 1.3 handshake") == goWorks || (report.SessionFeatures != nil) != goWorks {
			t.Errorf("Go's client works %v: notes %q, features %+v", goWorks, report.Notes, report.SessionFeatures)
		}
		if hasProblem(report, "standard TLS connection failed") || slices.Contains(report.Incomplete, coverage.CertificateNotRead) {
			t.Errorf("Go's client works %v: problems %q, incomplete %v", goWorks, report.Problems, report.Incomplete)
		}
	}
}
