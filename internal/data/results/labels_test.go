package results

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestLabels: what each kind of record is called in a report.
func TestLabels(t *testing.T) {
	serverRecord := func(host, name, protocol, transport, site string) Record {
		report := server(host, "443", "")
		report.Target.Name, report.Protocol, report.Target.Transport = name, protocol, transport
		return NewServerRecord(report, laptop, site)
	}
	client := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, laptop, "leeds")
	noNames := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, Origin{ID: "abc"}, "")
	nobody := NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}, Origin{}, "")
	unnamedHost := NewHostRecord(&hostreport.Report{}, laptop, "leeds")
	for _, c := range []struct {
		record Record
		want   string
	}{
		{serverRecord("a.example", "", netreport.ProtocolTLS, netreport.TransportTCP, ""), "a.example:443"},
		{serverRecord("192.0.2.1", "www.example", netreport.ProtocolTLS, netreport.TransportTCP, "leeds"), "192.0.2.1:443 (www.example) at leeds"},
		{serverRecord("a.example", "", netreport.ProtocolQUIC, "", ""), "a.example:443 over QUIC"},
		{serverRecord("a.example", "", netreport.ProtocolDTLS, "", ""), "a.example:443 over DTLS"},
		{serverRecord("a.example", "", netreport.ProtocolTLS, netreport.TransportUDP, ""), "a.example:443 over UDP"},
		{serverRecord("::1", "", netreport.ProtocolTLS, netreport.TransportTCP, ""), "[::1]:443 on laptop"},
		{client, "client 192.0.2.9 of laptop at leeds"},
		{noNames, "client 192.0.2.9 of machine abc"},
		{nobody, "client 192.0.2.9 of an unknown machine"},
		{unnamedHost, "host laptop at leeds"}, // the machine's own name could not be read
	} {
		if got := Label(c.record); got != c.want {
			t.Errorf("label %q, want %q", got, c.want)
		}
	}
	if _, ok := HTTP3Record(NewErrorRecord("a.example", "443", errors.New("x"), laptop, "")); ok {
		t.Error("a failure was said to have an HTTP/3 service")
	}
}

// TestLatestKeepsTheNewest: the newest record of each server, client and
// machine is kept wherever it is in the file, and the lists have a fixed order.
func TestLatestKeepsTheNewest(t *testing.T) {
	start := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	at := func(r Record, minute int) Record {
		r.SavedAt = start.Add(time.Duration(minute) * time.Minute)
		return r
	}
	client := func(address, startTLS, seen string) Record {
		return NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: address}, ListeningOn: ":25",
			Protocol: "tls", StartTLS: startTLS, Problems: []string{seen}}, laptop, "")
	}
	host := func(id, name string) Record {
		report := &hostreport.Report{}
		report.Machine.HostName = name
		return NewHostRecord(report, Origin{Name: name, ID: id}, "")
	}
	failure := func(name, text string) Record { return NewErrorRecord(name, "443", errors.New(text), laptop, "") }
	records := []Record{
		at(client("192.0.2.9", "smtp", "new"), 5), at(client("192.0.2.9", "smtp", "old"), 1),
		at(client("192.0.2.9", "", "no STARTTLS"), 1), at(client("192.0.2.1", "", "first"), 1),
		at(host("3", "c"), 1), at(host("1", "new"), 5), at(host("1", "old"), 1), at(host("2", "b"), 1),
		at(NewServerRecord(server("a.example", "443", "new"), laptop, ""), 5), at(NewServerRecord(server("a.example", "443", "old"), laptop, ""), 1),
		at(failure("z.example", "new"), 5), at(failure("z.example", "old"), 1), at(failure("y.example", "x"), 1), at(failure("x.example", "x"), 1),
	}
	servers, clients, hosts, failed := Latest(records)
	got := []string{}
	for _, r := range slices.Concat(servers, clients, hosts) {
		switch r.Kind {
		case KindServer:
			got = append(got, r.Server.Service)
		case KindClient:
			got = append(got, r.Client.Problems[0])
		case KindHost:
			got = append(got, r.Host.Machine.HostName)
		}
	}
	if want := []string{"new", "first", "new", "no STARTTLS", "new", "b", "c"}; !slices.Equal(got, want) {
		t.Errorf("kept %q, want %q", got, want)
	}
	if len(failed) != 3 || !strings.HasPrefix(failed[0], "x.example") || !strings.HasPrefix(failed[1], "y.example") || !strings.Contains(failed[2], ": new (") {
		t.Errorf("failures %q", failed)
	}
}

// TestReadWarnings: a damaged file is read as far as it can be, with a short
// warning for each line, and a file that is not there is an error.
func TestReadWarnings(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "results.jsonl")
	good := `{"record":"error","format":4,"target":{"host":"a.example","port":22},"error":"refused"}`
	lines := []string{
		good + " trailing",               // more than one value
		`{"record":"server","format":4}`, // no report
		`{"record":"client","format":4}`,
		`{"record":"host","format":4}`,
		`{"record":"error","format":4}`,
		`{"record":"error","format":4,"target":{"host":["` + strings.Repeat("long", 60) + `"]}}`, // wrong type
		strings.TrimSuffix(good, "}") + `,"novel":1}`,                                            // no version said who wrote it
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	records, warnings, err := Read(path)
	if err != nil || len(records) != 1 || len(warnings) != 7 {
		t.Fatalf("%d records, error %v, warnings:\n%s", len(records), err, strings.Join(warnings, "\n"))
	}
	for i, want := range []string{"line 1 skipped: it is not complete JSON", "line 2 skipped: it is not a", "line 3 skipped: it is not a",
		"line 4 skipped: it is not a", "line 5 skipped: it is not a", "line 6 skipped: it is not complete JSON", `("novel", written by an unnamed version)`} {
		if !strings.Contains(warnings[i], want) {
			t.Errorf("warning %d is %q, want %q", i, warnings[i], want)
		}
	}
	if text := shorten(errors.New(strings.Repeat("a", 200))); text != strings.Repeat("a", 80)+"..." {
		t.Errorf("a long message became %q", text)
	}
	if text := shorten(errors.New("short")); text != "short" {
		t.Errorf("a short message became %q", text)
	}
	if _, _, err := Read(filepath.Join(folder, "missing")); err == nil {
		t.Error("a missing file was read")
	}
	if err := Append(folder, NewErrorRecord("a", "1", errors.New("x"), laptop, "")); err == nil {
		t.Error("a record was added to a folder")
	}
}

// TestFindSortsTheChoices: the names offered are in order, each once.
func TestFindSortsTheChoices(t *testing.T) {
	servers := []Record{}
	for _, name := range []string{"c.example", "a.example", "b.example", "a.example"} {
		servers = append(servers, NewServerRecord(server(name, "443", ""), laptop, ""))
	}
	_, err := FindAll(servers, nil, nil, "missing")
	if err == nil || !strings.HasSuffix(err.Error(), ": a.example:443; b.example:443; c.example:443") {
		t.Errorf("error %v", err)
	}
}
