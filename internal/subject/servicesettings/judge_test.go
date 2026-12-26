package servicesettings

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// uses is a policy that notes what each version was judged as.
type uses map[string]string

func (u uses) Classify(protocol, name string, primitives []string) judgement.Verdict {
	return u.ClassifyAs(protocol, "", name, primitives)
}

func (u uses) ClassifyAs(_, use, name string, _ []string) judgement.Verdict {
	u[name] = use
	return judgement.Verdict{}
}

// ignoring takes the findings and keeps none; only its two methods are called.
type ignoring struct{ subject.HostFindings }

func (ignoring) Judge(string, string, judgement.Verdict)     {}
func (ignoring) NoteAbout(string, string, judgement.Verdict) {}

// TLS 1.2 is a fallback unless the setting leaves TLS 1.3 out: one that gives
// the lowest version, or switches one on, leaves the later ones as they are.
func TestLowestVersionIsAFallback(t *testing.T) {
	for _, test := range []struct {
		service, name, value string
		fallback             bool
	}{
		{"nginx", "ssl_protocols", "TLSv1.2 TLSv1.3", true},
		{"nginx", "ssl_protocols", "TLSv1.2", false},
		{"Dovecot", "ssl_min_protocol", "TLSv1.2", true},
		{"PostgreSQL", "ssl_min_protocol_version", "TLSv1.2", true},
		{"HAProxy", "bind ssl-min-ver", "TLSv1.2", true},
		{"HAProxy", "server ssl-min-ver", "TLSv1.2", true},
		{"HAProxy", "ssl-default-server-options ssl-min-ver", "TLSv1.2", true},
		{"OpenLDAP (slapd)", "tlsprotocolmin", "3.3", true},
		{"OpenVPN", "tls-version-min", "1.2", true},
		{"stunnel", "sslversionmin", "TLSv1.2", true},
		{"stunnel", "sslversion", "TLSv1.2", false},
		{"lighttpd", servicereport.LighttpdCommand, "MinProtocol TLSv1.2", true},
		{"Squid", "https_port tls-min-version", "1.2", true},
		{"vsftpd", "ssl_tlsv1_2", "YES", true},
		{"Redis", "tls-protocols", "TLSv1.2", false},
		{"Caddy", "protocols", "tls1.2", true},
		{"Caddy", "protocols", "tls1.2 tls1.2", false},
		{"Caddy", "srv0.tls_connection_policies.protocol_min", "tls1.2", true},
		{"Traefik", "minVersion", "VersionTLS12", true},
		{"Traefik", "serversTransport.minVersion", "VersionTLS12", true},
	} {
		s := servicereport.Setting{Service: test.service, Name: test.name, Value: test.value, File: "/f", Line: 1}
		for _, answer := range []string{hostreport.ReadyYes, hostreport.ReadyNo} {
			report := &hostreport.Report{ServiceSettings: []servicereport.Setting{s},
				PQReadiness: &hostreport.PQReadiness{Answers: hostreport.Answers{{ID: hostreport.AnswerTLS, Answer: answer}}}}
			judged := uses{}
			Subject{}.Judge(report, judged, ignoring{})
			// On a machine whose software has no ML-KEM, it is never one.
			want := ""
			if test.fallback && answer == hostreport.ReadyYes {
				want = subject.UseClassicalFallback
			}
			if use, asked := judged["TLS 1.2"]; !asked || use != want {
				t.Errorf("%s %s %s, machine %s: judged as %q (%v), want %q", test.service, test.name, test.value, answer, use, asked, want)
			}
		}
	}
}
