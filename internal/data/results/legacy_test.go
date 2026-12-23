package results

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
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

// TestEarlierSoftwareIsRead: up to format 3 a record had what each piece of
// software could do, and not what was seen of it. What must have been seen is
// put back, so that this version's rules can be applied.
func TestEarlierSoftwareIsRead(t *testing.T) {
	host := readLine(t, strings.ReplaceAll(`{"record":"host","format":3,"host_report":{
		"libraries":[
			{"name":"GnuTLS","upstream_version":"3.8.9","capabilities":["TLS 1.3"],"primitives":["GnuTLS-without-ML-KEM"]},
			{"name":"Botan","upstream_version":"3.7.1","capabilities":["TLS 1.3","ML-KEM"],"primitives":["Botan-with-ML-KEM"]},
			{"name":"OpenSSL","upstream_version":"3.5.1","capabilities":["ML-KEM"],"primitives":["OpenSSL-3.5-or-later"]},
			{"name":"rustls","upstream_version":"0.23.42","description":"built into a Rust program, with ring 0.17.14","capabilities":[],"primitives":["rustls-without-ML-KEM"]},
			{"name":"rustls","upstream_version":"0.23.10","description":"built into a Rust program, with aws-lc-rs 1.9.0","capabilities":["ML-KEM"],"primitives":["rustls-with-ML-KEM"]}],
		"java":[
			{"path":"/j/17","version":"17.0.19","vendor":"Azul","capabilities":["TLS 1.3","ML-KEM in TLS"],"primitives":["Java-TLS-ML-KEM-backported"]},
			{"path":"/j/21","version":"21.0.5","vendor":"Red Hat, Inc.","capabilities":["TLS 1.3"],"primitives":["Java-FIPS-no-post-quantum"]},
			{"path":"/j/22","version":"21.0.5","capabilities":["TLS 1.3"],"primitives":["Java-9-to-23"]}],
		"java_libraries":[{"name":"Bouncy Castle","capabilities":["ML-KEM","X25519MLKEM768 in TLS (offered first)"]}],
		"go_programs":[{"path":"/g","go_version":"go1.25.1","capabilities":["Go FIPS 140-3 module (v1.0.0)"],"primitives":[]}]}}`, "\n", "")).Host
	evidence := func(found, with []string, looked ...string) softwarereport.LibraryEvidence {
		return softwarereport.LibraryEvidence{LookedFor: append([]string{}, looked...), FoundInFile: found, BuiltWith: with}
	}
	none := []string{}
	for i, want := range []softwarereport.LibraryEvidence{
		evidence(none, none, "ML-KEM"), evidence([]string{"ML-KEM"}, none, "ML-KEM"), evidence(none, none),
		evidence(none, []string{"ring 0.17.14"}), evidence(none, []string{"aws-lc-rs 1.9.0", "rustls-post-quantum"}),
	} {
		if l := host.Libraries[i]; !reflect.DeepEqual(l.LibraryEvidence, want) {
			t.Errorf("%s %s: got %+v, want %+v", l.Name, l.UpstreamVersion, l.LibraryEvidence, want)
		}
	}
	if j := host.Java; !j[0].HybridGroupInFiles.IsYes() || !j[1].NSSFIPSOnly || j[2].NSSFIPSOnly || j[2].HybridGroupInFiles != scalar.Unknown {
		t.Errorf("Java: %+v", j)
	}
	if got := host.JavaLibraries[0].FoundInFile; !reflect.DeepEqual(got, []string{"ML-KEM", "X25519MLKEM768", "X25519MLKEM768 first"}) {
		t.Errorf("Bouncy Castle: %v", got)
	}
	if g := host.GoPrograms[0]; g.FIPSModule != "v1.0.0" || g.BoringCrypto {
		t.Errorf("Go: %+v", g)
	}
}

// TestEarlierStrictSQLServer: SQL Server's second TLS report had another name.
func TestEarlierStrictSQLServer(t *testing.T) {
	server := readLine(t, `{"record":"server","format":3,"server_report":{"target":{"host":"sql.example","port":1433,"transport":"tcp"},"starttls":"mssql","tls_strict":{"protocol_versions":[{"version":"TLS 1.3","supported":true}]}}}`).Server
	if server.MSSQLStrict == nil || len(server.MSSQLStrict.ProtocolVersions) != 1 {
		t.Errorf("the strict report: %+v", server.MSSQLStrict)
	}
}

// TestEarlierIdentityIsRead: up to format 3 the name a server was asked for
// and an SSH client's introduction were only inside the protocol's own
// report. The keys must come out as they did then, or a rescan would sit
// beside the old result instead of replacing it.
func TestEarlierIdentityIsRead(t *testing.T) {
	for line, want := range map[string]string{
		`{"record":"server","server_report":{"target":{"host":"192.0.2.10","port":443},"protocol":"tls","tls":{"server_name_sent":"WWW.example.com"}}}`:      "192.0.2.10:443:www.example.com",
		`{"record":"server","server_report":{"target":{"host":"www.example.com","port":443},"protocol":"tls","tls":{"server_name_sent":"www.example.com"}}}`: "www.example.com:443",
	} {
		if key := ServerKey(readLine(t, line)); key != want {
			t.Errorf("key %q, want %q", key, want)
		}
	}
	client := readLine(t, `{"record":"client","client_report":{"listening_on":":22","client":{"ip_address":"192.0.2.9","port":5},"protocol":"ssh","ssh":{"client_banner":"SSH-2.0-PuTTY"}}}`)
	if key := ClientKey(client); !strings.HasPrefix(key, "192.0.2.9>:22:ssh:SSH-2.0-PuTTY|") {
		t.Errorf("client key %q", key)
	}
}

// TestEarlierSoftwareDetails: the rarer cases of TestEarlierSoftwareIsRead.
func TestEarlierSoftwareDetails(t *testing.T) {
	host := readLine(t, strings.ReplaceAll(`{"record":"host","format":3,"host_report":{
		"libraries":[
			{"name":"rustls","upstream_version":"0.23.42","description":"built into a Rust program, with both ring and aws-lc-rs","capabilities":["ML-KEM"]},
			{"name":"rustls","upstream_version":"0.23.10","description":"built into a Rust program, with something new","capabilities":[]},
			{"name":"OpenSSH","upstream_version":"9.5","capabilities":[]},
			{"name":"OpenSSH","upstream_version":"8.1","capabilities":[]},
			{"name":"OpenSSH","upstream_version":"9.9","capabilities":["ML-KEM"]},
			{"name":"GnuTLS","upstream_version":"3.8.9","capabilities":[],"primitives":[]},
			{"name":"GnuTLS","upstream_version":"3.8.9","capabilities":[],"primitives":["GnuTLS-without-ML-KEM"]}],
		"running":{"replaced":[{"name":"GnuTLS","version":"3.8.9","capabilities":["ML-KEM"],"primitives":["GnuTLS-with-ML-KEM"]}]},
		"java":[
			{"path":"/a","version":"21.0.5","capabilities":["TLS 1.3"],"primitives":["Java-TLS-ML-KEM-disabled"]},
			{"path":"/b","version":"21.0.5","capabilities":["TLS 1.3","ML-KEM in TLS"],"primitives":[]},
			{"path":"/c","version":"27","capabilities":["TLS 1.3"],"primitives":["Java-TLS-ML-KEM-disabled"]},
			{"path":"/d","version":"27","capabilities":["TLS 1.3"],"primitives":["Java-TLS-ML-KEM-disabled"],"tls_disabled_algorithms":["x25519mlkem768"]},
			{"path":"/e","version":"27","capabilities":["TLS 1.3"],"primitives":[],"capabilities_note":"X25519MLKEM768 is not in this Java's TLS code"},
			{"path":"/f","version":"27","capabilities":["TLS 1.3","ML-KEM in TLS"],"primitives":["Java-27-or-later"]}],
		"java_libraries":[{"name":"Bouncy Castle","capabilities":["X25519MLKEM768 in TLS (offered after the classical groups)"]}],
		"go_programs":[{"path":"/g","go_version":"go1.22.1","capabilities":["BoringCrypto (FIPS)"]},{"path":"/h","go_version":"go1.25.1","capabilities":["TLS 1.3"]}]}}`, "\n", "")).Host

	none := []string{}
	for i, want := range []softwarereport.LibraryEvidence{
		{LookedFor: none, FoundInFile: none, BuiltWith: []string{"aws-lc-rs", "ring"}},
		{LookedFor: none, FoundInFile: none, BuiltWith: none},
		{LookedFor: none, FoundInFile: none, BuiltWith: []string{catalogue.OpenSSHForWindows}},
		{LookedFor: none, FoundInFile: none, BuiltWith: none}, // too old to have had ML-KEM anywhere
		{LookedFor: none, FoundInFile: none, BuiltWith: none},
		{LookedFor: none, FoundInFile: none, BuiltWith: none}, // it was never asked
		{LookedFor: []string{"ML-KEM"}, FoundInFile: none, BuiltWith: none},
	} {
		if l := host.Libraries[i]; !reflect.DeepEqual(l.LibraryEvidence, want) {
			t.Errorf("%s %s: got %+v, want %+v", l.Name, l.UpstreamVersion, l.LibraryEvidence, want)
		}
	}
	if old := host.Running.Replaced[0]; !reflect.DeepEqual(old.FoundInFile, []string{"ML-KEM"}) {
		t.Errorf("the replaced library: %+v", old)
	}
	for i, want := range []scalar.Tri{scalar.Yes, scalar.Yes, scalar.No, scalar.Unknown, scalar.No, scalar.Unknown} {
		if j := host.Java[i]; j.HybridGroupInFiles != want {
			t.Errorf("Java %s: the group in its files is %s, want %s", j.Path, j.HybridGroupInFiles.YesNo(), want.YesNo())
		}
	}
	if got := host.JavaLibraries[0].FoundInFile; !reflect.DeepEqual(got, []string{"X25519MLKEM768"}) {
		t.Errorf("Bouncy Castle: %v", got)
	}
	if g := host.GoPrograms; !g[0].BoringCrypto || g[0].FIPSModule != "" || g[1].BoringCrypto || g[1].FIPSModule != "" {
		t.Errorf("Go: %+v", g)
	}
}

// TestEarlierAnswerNoneFound: v0.1.0 and v0.2.0 wrote "none found". A part used
// by nothing has no programs, rather than one with no name.
func TestEarlierAnswerNoneFound(t *testing.T) {
	r := readLine(t, `{"record":"host","host_report":{"pq_readiness":{"vpn":"none found","parts":[{"protocol":"TLS","what":"OpenSSL"}]}}}`).Host.PQReadiness
	if got := r.Answer(hostreport.AnswerVPN); got != hostreport.ReadyNone {
		t.Errorf("VPN: %q", got)
	}
	if got := r.Parts[0].Programs; len(got) != 0 {
		t.Errorf("programs: %q", got)
	}
}
