package vnc

import (
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	vncsubject "github.com/clavesight/clavesight/internal/subject/vnc"
)

// TestSecondHandshake: one handshake shows only what the server chose. A
// second, offering only the other kind of key exchange, is made where that
// leaves the answer open, and only there.
func TestSecondHandshake(t *testing.T) {
	t.Parallel()
	web := httptest.NewTLSServer(nil) // for its certificate only
	certificates := web.TLS.Certificates
	web.Close()
	hybrid, classical := []tls.CurveID{tls.X25519MLKEM768}, []tls.CurveID{tls.X25519}
	accepting := func(groups []tls.CurveID, newest uint16) *tls.Config {
		return &tls.Config{Certificates: certificates, CurvePreferences: groups, MaxVersion: newest}
	}
	always := func(config *tls.Config) func(*tls.ClientHelloInfo) *tls.Config {
		return func(*tls.ClientHelloInfo) *tls.Config { return config }
	}
	offersBoth := func(hello *tls.ClientHelloInfo) bool {
		return slices.Contains(hello.SupportedCurves, tls.X25519) && slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768)
	}
	for _, test := range []struct {
		name     string
		subtypes []uint32
		config   func(*tls.ClientHelloInfo) *tls.Config
		blocked  bool // the second connection is refused

		connections      int32
		state, readiness string
		groups, versions string
		note             string
	}{
		{name: "takes both", subtypes: []uint32{261}, config: always(accepting(append(hybrid, classical...), 0)),
			connections: 2, state: judgement.PQWithFallback, readiness: hostreport.ReadyYes,
			groups: "X25519MLKEM768 x25519", versions: "TLS 1.3", note: "two handshakes"},
		{name: "ML-KEM only", subtypes: []uint32{261}, config: always(accepting(hybrid, 0)),
			connections: 2, state: judgement.PQOnly, readiness: hostreport.ReadyYes,
			groups: "X25519MLKEM768", versions: "TLS 1.3", note: "a single handshake (a second, offering only classical key exchange, was refused)"},
		{name: "TLS 1.2 for the others", subtypes: []uint32{261}, config: func(hello *tls.ClientHelloInfo) *tls.Config {
			if offersBoth(hello) {
				return accepting(hybrid, 0)
			}
			return accepting(classical, tls.VersionTLS12)
		}, connections: 2, state: judgement.PQWithFallback, readiness: hostreport.ReadyYes,
			groups: "X25519MLKEM768", versions: "TLS 1.2 TLS 1.3", note: "two handshakes"},
		{name: "blocked", subtypes: []uint32{261}, config: always(accepting(nil, 0)), blocked: true,
			connections: 2, state: judgement.Unknown, readiness: hostreport.ReadyYes,
			groups: "X25519MLKEM768", versions: "TLS 1.3", note: "a single handshake"},
		{name: "another way in", subtypes: []uint32{258, 261}, config: always(accepting(nil, 0)),
			connections: 1, state: judgement.PQWithFallback, readiness: hostreport.ReadyPartly,
			groups: "X25519MLKEM768", versions: "TLS 1.3", note: "a single handshake"},
		{name: "classical only", subtypes: []uint32{261}, config: always(accepting(classical, 0)),
			connections: 2, state: judgement.NoPQ, readiness: hostreport.ReadyNo,
			groups: "x25519", versions: "TLS 1.3", note: "a single handshake (a second, offering only post-quantum key exchange, was refused)"},
		{name: "classical first", subtypes: []uint32{261}, config: func(hello *tls.ClientHelloInfo) *tls.Config {
			if offersBoth(hello) {
				return accepting(classical, 0)
			}
			return accepting(hybrid, 0)
		}, connections: 2, state: judgement.ClassicalPreferred, readiness: hostreport.ReadyYes,
			groups: "x25519 X25519MLKEM768", versions: "TLS 1.3", note: "two handshakes"},
		{name: "classical, then blocked", subtypes: []uint32{261}, config: always(accepting(classical, 0)), blocked: true,
			connections: 2, state: judgement.Unknown, readiness: hostreport.ReadyUnknown,
			groups: "x25519", versions: "TLS 1.3", note: "a single handshake"},
		{name: "TLS 1.2", subtypes: []uint32{261}, config: always(accepting(nil, tls.VersionTLS12)),
			connections: 1, state: judgement.NoPQ, readiness: hostreport.ReadyNo,
			groups: "", versions: "TLS 1.2", note: "a single handshake"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			address, count := serve(t, func(number int32, conn net.Conn) {
				if test.blocked && number > 1 {
					io.WriteString(conn, "RFB 003.008\n")
					readBytes(conn, 12)
					conn.Write([]byte{0, 0, 0, 0, 1, 'x'})
					return
				}
				// VeNCrypt and nothing else: the types beside it are other ways in.
				veNCryptAlone(conn, test.subtypes...)
				readUint32(conn)
				conn.Write([]byte{1})
				config := &tls.Config{Certificates: certificates, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					return test.config(hello), nil
				}}
				_ = tls.Server(conn, config).Handshake()
			})
			report := &netreport.Server{}
			report.VNC, report.TLS = (&Scanner{Address: address, Host: "vnc.test", Timeout: 2 * time.Second}).Scan()
			if report.TLS == nil {
				t.Fatalf("no TLS result: %q", report.VNC.Problems)
			}
			if got := count.Load(); got != test.connections {
				t.Errorf("%d connections, want %d", got, test.connections)
			}
			if got := (vncsubject.Subject{}).Summary(report).KeyExchange; got.State != test.state {
				t.Errorf("key exchange %q, want %q", got, test.state)
			}
			if got := (vncsubject.Subject{}).Readiness(report); got.Answer != test.readiness {
				t.Errorf("readiness %q, want %q", got, test.readiness)
			}
			groups, versions := []string{}, []string{}
			for _, group := range report.TLS.KeyExchange.TLS13Groups {
				groups = append(groups, group.Name)
			}
			for _, version := range report.TLS.ProtocolVersions {
				versions = append(versions, version.Version)
			}
			if got := strings.Join(groups, " "); got != test.groups {
				t.Errorf("groups %q, want %q", got, test.groups)
			}
			if got := strings.Join(versions, " "); got != test.versions {
				t.Errorf("versions %q, want %q", got, test.versions)
			}
			if len(report.TLS.Certificates) != 1 {
				t.Errorf("%d certificates", len(report.TLS.Certificates))
			}
			if notes := strings.Join(report.VNC.Notes, "\n"); !strings.Contains(notes, test.note) {
				t.Errorf("notes %q, want %q", notes, test.note)
			}
			if doubt := len(report.TLS.Problems) + len(report.VNC.Incomplete); (doubt > 0) != test.blocked {
				t.Errorf("problems %q, incomplete %q", report.TLS.Problems, report.VNC.Incomplete)
			}
		})
	}
}

// veNCryptAlone is veNCrypt for a server that offers no other type.
func veNCryptAlone(conn net.Conn, subtypes ...uint32) {
	io.WriteString(conn, "RFB 003.008\n")
	readBytes(conn, 12)
	conn.Write([]byte{1, vncreport.TypeVeNCrypt})
	readBytes(conn, 1)
	sendSubtypes(conn, subtypes...)
}
