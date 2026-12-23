package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/quic"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

func TestHTTP3Target(t *testing.T) {
	tests := []struct {
		advert, host, port string
		ok                 bool
	}{
		{`h3=":443"; ma=86400`, "", "443", true},
		{`h3=":8443"`, "", "8443", true},
		{`h3="QUIC.example.com:443"; ma=3600; persist=1`, "quic.example.com", "443", true},
		{`h3="[2001:db8::1]:443"`, "2001:db8::1", "443", true},
		{`h3="example.com"`, "", "", false},
		{`h3=`, "", "", false},
	}
	for _, test := range tests {
		host, port, err := http3Target(test.advert)
		if host != test.host || port != test.port || (err == nil) != test.ok {
			t.Errorf("%s: got %q %q %v", test.advert, host, port, err)
		}
	}
}

// TestHTTP3NotScanned: the cases where the advert is only reported, each
// with its reason. None of them sends anything, so no server is needed.
func TestHTTP3NotScanned(t *testing.T) {
	tests := []struct {
		advert  string
		options Options
		note    string
	}{
		{`h3=":443"`, Options{Host: "www.example.com", Port: "443", QUICCheck: QUICCheckOff}, "--quic-check off"},
		{`h3="quic.example.com:443"`, Options{Host: "www.example.com", Port: "443"}, "use --follow-redirects"},
		{`h3="quic.example.net:443"`, Options{Host: "www.example.com", Port: "443", FollowRedirects: true}, "outside the domain example.com"},
		{`h3="nonsense"`, Options{Host: "www.example.com", Port: "443"}, "could not be read"},
	}
	for _, test := range tests {
		report := &netreport.Server{HTTPS: &httpreport.Report{HTTP3: test.advert}}
		checkHTTP3(report, test.options)
		if report.QUICScan != nil || !strings.Contains(report.HTTPS.HTTP3Note, test.note) {
			t.Errorf("%s: note %q, scanned %v", test.advert, report.HTTPS.HTTP3Note, report.QUICScan != nil)
		}
	}
}

// startQUICServer starts a local QUIC server offering HTTP/3 and accepting
// the given groups, and returns its UDP port.
func startQUICServer(t *testing.T, accepted []tls.CurveID) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:       []string{"h3"},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: accepted,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = endpoint.Close(ctx)
	})
	_, port, _ := net.SplitHostPort(endpoint.LocalAddr().String())
	return port
}

// TestHTTP3Scanned: a web server that advertises HTTP/3 on this machine
// has its QUIC service scanned as part of the same scan, and with
// --quic-check off it is not.
func TestHTTP3Scanned(t *testing.T) {
	t.Parallel()
	quicPort := startQUICServer(t, []tls.CurveID{tls.CurveP256})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":`+quicPort+`"; ma=86400`)
		w.Write([]byte("hello"))
	}))
	t.Cleanup(server.Close)
	_, tcpPort, _ := net.SplitHostPort(server.Listener.Addr().String())

	report, err := Scan(Options{Host: "127.0.0.1", Port: tcpPort, Timeout: 2 * time.Second, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	quicReport := report.QUICScan
	if quicReport == nil {
		t.Fatalf("QUIC not scanned; HTTPS check: %+v", report.HTTPS)
	}
	if quicReport.Target.Port.String() != quicPort || quicReport.Protocol != ProtocolQUIC || quicReport.TLS == nil {
		t.Fatalf("QUIC report: target %+v, protocol %q", quicReport.Target, quicReport.Protocol)
	}
	groups := []string{}
	for _, group := range quicReport.TLS.KeyExchange.TLS13Groups {
		groups = append(groups, group.Name)
	}
	if strings.Join(groups, ", ") != "secp256r1 (P-256)" {
		t.Errorf("QUIC groups = %v", groups)
	}
	if !strings.HasPrefix(report.HTTPS.HTTP3Note, "scanned") || !strings.Contains(quicReport.ProtocolDetection, "Alt-Svc") {
		t.Errorf("note %q, detection %q", report.HTTPS.HTTP3Note, quicReport.ProtocolDetection)
	}

	report, err = Scan(Options{Host: "127.0.0.1", Port: tcpPort, Timeout: 2 * time.Second, RedirectCheck: RedirectOn, QUICCheck: QUICCheckOff})
	if err != nil {
		t.Fatal(err)
	}
	if report.QUICScan != nil || !strings.Contains(report.HTTPS.HTTP3Note, "--quic-check off") {
		t.Errorf("with --quic-check off: scanned %v, note %q", report.QUICScan != nil, report.HTTPS.HTTP3Note)
	}
}
