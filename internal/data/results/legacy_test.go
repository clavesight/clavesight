package results

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// readLine reads one record as a results file of its own.
func readLine(t *testing.T, line string) Record {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.jsonl")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	records, warnings, err := Read(path)
	if err != nil || len(records) != 1 || len(warnings) != 0 {
		t.Fatalf("read %d records, warnings %q, error %v", len(records), warnings, err)
	}
	return records[0]
}

// TestEarlierAnswersAreRead: v0.4.0 and earlier saved the answers, in a field
// for each, and an answer beside each certificate and connection.
func TestEarlierAnswersAreRead(t *testing.T) {
	host := readLine(t, strings.ReplaceAll(`{"record":"host","host_report":{
		"pq_readiness":{"tls":"partly","ssh":"yes","data_at_rest":"no","certificates":"no",
			"parts":[{"protocol":"TLS","what":"OpenSSL 3.0.13","post_quantum":"no","used_by":"nginx, sshd and 21 more; listening on 443"}],
			"images":[{"name":"web","tls":"no","ssh":"none"}]},
		"certificates":[{"subject":"CN=a","post_quantum":"no","why":"key RSA 2048"}],
		"vpn":{"ipsec":[{"name":"office","post_quantum":"yes","why":"requires ML-KEM"}],"wireguard":[{"name":"wg0","post_quantum":"no","why":"no key"}]}}}`, "\n", "")).Host
	r := host.PQReadiness
	want := hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyPartly, hostreport.AnswerSSH, hostreport.ReadyYes,
		hostreport.AnswerDisk, hostreport.ReadyNo, hostreport.AnswerCertificate, hostreport.ReadyNo)
	if !reflect.DeepEqual(r.Answers, want) {
		t.Errorf("got %+v, want %+v", r.Answers, want)
	}
	if len(r.Images) != 1 || r.Images[0].Name != "web" || r.Images[0].Answers.Of(hostreport.AnswerTLS) != hostreport.ReadyNo {
		t.Errorf("images: %+v", r.Images)
	}
	if len(r.Parts) != 1 || r.Parts[0].Protocol != hostreport.AnswerTLS || r.Parts[0].PostQuantum != hostreport.ReadyNo ||
		r.Parts[0].UsedBy() != "nginx, sshd and 21 more; listening on 443" {
		t.Errorf("parts: %+v", r.Parts)
	}
	if r.Answer(hostreport.AnswerVPN) != "" {
		t.Errorf("VPN was not answered, but reads as %q", r.Answer(hostreport.AnswerVPN))
	}
	if c := host.Certificates[0]; c.PostQuantum != hostreport.ReadyNo || c.Why != "key RSA 2048" {
		t.Errorf("certificate: %+v", c)
	}
	if v := host.VPN; v.IPsec[0].PostQuantum != hostreport.ReadyYes || v.WireGuard[0].Why != "no key" {
		t.Errorf("VPN: %+v", v)
	}
}

// TestEarlierTransport: the first records did not say TCP or UDP, and
// OpenVPN's said it only in the name of the service.
func TestEarlierTransport(t *testing.T) {
	const line = `{"record":"server","format":2,"server_report":{"target":{"host":"vpn.example.com","port":"443"},"protocol":"tls","service":"OpenVPN over UDP (TLS control channel)"}}`
	udp := readLine(t, line)
	if udp.Server.Target.Transport != netreport.TransportUDP || ServerLabel(udp) != "vpn.example.com:443 over UDP" {
		t.Errorf("transport %q, label %q", udp.Server.Target.Transport, ServerLabel(udp))
	}
	tcp := readLine(t, strings.Replace(line, "UDP", "TCP", 1))
	if tcp.Server.Target.Transport != netreport.TransportTCP {
		t.Errorf("transport %q", tcp.Server.Target.Transport)
	}
}

// A record that a scan printed (--format json) can be read as a results file:
// what was judged is worked out again, and the overview is passed over.
func TestPrintedReportsAreRead(t *testing.T) {
	record := readLine(t, `{"record":"readiness","format":4,"readiness_report":{"servers":[]}}
{"record":"error","format":4,"target":{"host":"a.example","port":22},"error":"refused","judged":{"anything":1}}`)
	if record.Kind != KindError || record.Target.Host != "a.example" {
		t.Errorf("read %+v", record)
	}
}
