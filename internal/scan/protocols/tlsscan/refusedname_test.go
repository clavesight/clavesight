package tlsscan

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// startFussyServer runs a TLS server that goes on only with the hellos that
// accepts allows. It hangs up on the others, says nothing, or sends an alert.
func startFussyServer(t *testing.T, config *tls.Config, refusal string, accepts func(*tls.ClientHelloInfo) bool) string {
	t.Helper()
	config = config.Clone()
	config.NextProtos = []string{"h2"}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if accepts(hello) {
			return nil, nil
		}
		switch refusal {
		case "late": // as Caddy does: once the key exchange is chosen
			return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return nil, errors.New("no certificate for that name")
			}}, nil
		case "silent":
			time.Sleep(2 * time.Second)
		case "alert":
			_, _ = hello.Conn.Write([]byte{21, 3, 3, 0, 2, 2, alertUnrecognizedName})
		}
		hello.Conn.Close()
		return nil, errors.New("refused")
	}
	return "127.0.0.1:" + startTestServer(t, config)
}

// A server that turns away the name asked for is scanned without one, and the
// report says so. Its certificate is still checked against the name.
func TestServerThatRefusesTheName(t *testing.T) {
	config := testServerConfig(t)
	// The certificates are trusted, so that only the name can be wrong.
	trustStore = x509.NewCertPool()
	t.Cleanup(func() { trustStore = nil }) // (after the parts below, which run at once)
	for _, certificate := range config.Certificates {
		parsed, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		trustStore.AddCert(parsed)
	}
	noName := func(hello *tls.ClientHelloInfo) bool { return hello.ServerName == "" }
	noNameButALPN := func(hello *tls.ClientHelloInfo) bool { return noName(hello) && len(hello.SupportedProtos) > 0 }
	for _, test := range []struct {
		name, refusal string
		accepts       func(*tls.ClientHelloInfo) bool
		alpn          bool
	}{
		{"hangs up", "hang up", noName, false},
		{"silent", "silent", noName, false},
		{"alert", "alert", noName, false},
		{"alert, late", "late", noName, false},
		{"wants ALPN too", "alert", noNameButALPN, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			address := startFussyServer(t, config, test.refusal, test.accepts)
			report := (&Scanner{Address: address, Host: "www.test", Timeout: 300 * time.Millisecond}).Scan()
			if len(report.KeyExchange.TLS13Groups) == 0 || len(report.Certificates) == 0 || len(report.Problems) != 0 || len(report.Incomplete) != 0 {
				t.Fatalf("groups %v, %d certificates, problems %q, incomplete %q", report.KeyExchange.TLS13Groups, len(report.Certificates), report.Problems, report.Incomplete)
			}
			if report.ServerNameSent != "" || !slices.Contains(report.Notes, refusedNameNote("www.test")) || slices.Contains(report.Notes, alpnNote) != test.alpn {
				t.Errorf("sent %q, notes %q", report.ServerNameSent, report.Notes)
			}
			only := (&Scanner{Address: address, Host: "www.test", OnlyThisName: true, Timeout: 300 * time.Millisecond}).Scan()
			if only.ServerNameSent != "www.test" || len(only.Certificates) != 0 || slices.Contains(only.Notes, refusedNameNote("www.test")) {
				t.Errorf("for this name only: sent %q, %d certificates, notes %q", only.ServerNameSent, len(only.Certificates), only.Notes)
			}
			if check := report.Certificates[0].VerificationError; !strings.Contains(check, "www.test") {
				t.Errorf("the certificate was not checked for the name: %q", check)
			}
		})
	}
}

// A server that will not have any of the names, or that needs one it was not
// given, is not scanned, and the report says what to try.
func TestAdviceAboutTheName(t *testing.T) {
	config := testServerConfig(t)
	nobody := func(*tls.ClientHelloInfo) bool { return false }
	for _, test := range []struct{ host, refusal, want, not string }{
		{"192.0.2.1", "hang up", "does not send, give it with --sni NAME", "alert"},
		{"192.0.2.1", "silent", "does not send, give it with --sni NAME", "alert"},
		{"192.0.2.1", "alert", "Scanning by IP address sends none", "does not know the name"},
		{"www.test", "hang up", "It hung up without saying why", "--sni"},
		{"www.test", "silent", "did not answer in time", "--sni"},
		{"www.test", "alert", `it does not know the name "www.test"`, "Scanning by IP address"},
	} {
		t.Run(test.host+" "+test.refusal, func(t *testing.T) {
			t.Parallel()
			address := startFussyServer(t, config, test.refusal, nobody)
			report := (&Scanner{Address: address, Host: test.host, Timeout: 200 * time.Millisecond}).Scan()
			problems := strings.Join(report.Problems, "\n")
			if !strings.Contains(problems, test.want) || strings.Contains(problems, test.not) {
				t.Errorf("problems %q", problems)
			}
			if sent := strings.TrimPrefix(test.host, "192.0.2.1"); report.ServerNameSent != sent {
				t.Errorf("sent %q", report.ServerNameSent)
			}
		})
	}
}

// A server that chooses a key exchange and then refuses the name is not said to
// have no TLS 1.2, nor to be "PQ only".
func TestServerThatStalls(t *testing.T) {
	config := testServerConfig(t)
	nobody := func(*tls.ClientHelloInfo) bool { return false }
	for host, want := range map[string]string{"192.0.2.1": "It may need a site name", "www.test": `It may not know the name "www.test"`} {
		report := (&Scanner{Address: startFussyServer(t, config, "late", nobody), Host: host, Timeout: 2 * time.Second}).Scan()
		problems := strings.Join(report.Problems, "\n")
		if len(report.KeyExchange.TLS13Groups) == 0 || !strings.Contains(problems, want) || !hasProblem(report, tlsreport.UnansweredTLS12) ||
			strings.Contains(problems, "could not be determined") {
			t.Errorf("%s: groups %v, problems %q", host, report.KeyExchange.TLS13Groups, report.Problems)
		}
	}
}
