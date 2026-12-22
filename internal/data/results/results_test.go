package results

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// laptop is the machine the test records come from.
var laptop = Origin{Name: "laptop", ID: "0123456789abcdef", IDSource: IDFromSystem}

// server makes a small server report.
func server(host, port, service string) *netreport.Server {
	return &netreport.Server{Target: netreport.Target{Host: host, Port: scalar.ParsePort(port)}, Service: service, TLS: &tlsreport.Report{}}
}

func TestAppendAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := Append(path, NewServerRecord(server("a.example", "443", "first"), laptop, "")); err != nil {
		t.Fatal(err)
	}

	// A damaged line, as left by a write cut short, then more records.
	file, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	file.WriteString(`{"record":"server","server_rep` + "\n" + `{"something":"else"}` + "\n")
	file.Close()
	Append(path, NewErrorRecord("b.example", "22", errors.New("connection refused"), laptop, ""))
	Append(path, NewClientRecord(&netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}, Protocol: "ssh",
		Introduced: "SSH-2.0-OpenSSH_10.0", SSH: &sshreport.ClientReport{ClientBanner: "SSH-2.0-OpenSSH_10.0"}}, laptop, "leeds"))

	records, warnings, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || records[0].Server.Service != "first" || records[1].Error != "connection refused" || records[2].Client == nil {
		t.Errorf("records: %+v", records)
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "line 2") || !strings.Contains(warnings[1], "not a Clavesight record") {
		t.Errorf("warnings: %v", warnings)
	}
	if records[0].SavedAt.IsZero() {
		t.Error("no time saved")
	}
	if r := records[2]; r.ScannedFrom != "laptop" || r.MachineID != "0123456789abcdef" || r.MachineIDSource != IDFromSystem || r.Site != "leeds" {
		t.Errorf("origin not saved: %+v", r)
	}
}

func TestLatest(t *testing.T) {
	at := func(minutes int) time.Time { return time.Date(2026, 12, 6, 10, minutes, 0, 0, time.UTC) }
	record := func(r Record, minutes int) Record { r.SavedAt = at(minutes); return r }

	sniReport := server("192.0.2.1", "443", "with SNI")
	sniReport.TLS.ServerNameSent = "www.example"
	sniReport.NoteName() // as a scan does

	records := []Record{
		record(NewServerRecord(server("a.example", "443", "old"), laptop, ""), 0),
		record(NewServerRecord(server("A.example", "443", "new"), laptop, ""), 5), // same server, newer
		record(NewServerRecord(server("192.0.2.1", "443", "no SNI"), laptop, ""), 1),
		record(NewServerRecord(sniReport, laptop, ""), 2),                                  // a different server name on the same address
		record(NewErrorRecord("a.example", "443", errors.New("timed out"), laptop, ""), 3), // older than the success
		record(NewServerRecord(server("b.example", "22", "before failing"), laptop, ""), 1),
		record(NewErrorRecord("b.example", "22", errors.New("refused"), laptop, ""), 9), // newer than the success
		record(NewErrorRecord("c.example", "443", errors.New("no such host"), laptop, ""), 4),
	}
	servers, clients, _, failed := Latest(records)

	services := []string{}
	for _, s := range servers {
		services = append(services, s.Server.Service)
	}
	if strings.Join(services, ",") != "no SNI,with SNI,new,before failing" {
		t.Errorf("servers: %v", services)
	}
	if len(clients) != 0 {
		t.Errorf("clients: %v", clients)
	}
	if len(failed) != 2 || !strings.HasPrefix(failed[0], "b.example port 22: refused") || !strings.HasPrefix(failed[1], "c.example port 443: no such host") {
		t.Errorf("failed: %v", failed)
	}
}

// TestMachineAndSite checks that the same name scanned from two machines,
// or at two sites, is kept apart only when it should be.
func TestMachineAndSite(t *testing.T) {
	server1 := Origin{Name: "server1", ID: "1111111111111111", IDSource: IDFromSystem}
	server2 := Origin{Name: "server2", ID: "2222222222222222", IDSource: IDFromMAC}
	client := func() *netreport.Client {
		return &netreport.Client{Client: netreport.ClientAddress{IPAddress: "127.0.0.1"}, ListeningOn: ":8443", Protocol: "tls"}
	}

	records := []Record{
		NewServerRecord(server("localhost", "443", "on server1"), server1, ""),
		NewServerRecord(server("localhost", "443", "on server2"), server2, ""),     // another machine's localhost
		NewServerRecord(server("www.example", "443", "from server1"), server1, ""), // the same public server...
		NewServerRecord(server("www.example", "443", "from server2"), server2, ""), // ...from two machines: one server
		NewServerRecord(server("10.0.0.5", "443", "london"), server1, "london"),
		NewServerRecord(server("10.0.0.5", "443", "leeds"), server1, "Leeds"), // the same laptop at another site
		NewServerRecord(server("10.0.0.5", "443", "leeds again"), server2, "leeds"),
		NewClientRecord(client(), server1, ""),
		NewClientRecord(client(), server2, ""), // ":8443" on another machine
		NewErrorRecord("127.0.0.1", "22", errors.New("refused"), server1, ""),
	}
	servers, clients, _, failed := Latest(records)

	labels := []string{}
	for _, s := range servers {
		labels = append(labels, ServerLabel(s)+"="+s.Server.Service)
	}
	want := "10.0.0.5:443 at leeds=leeds again,10.0.0.5:443 at london=london," +
		"localhost:443 on server1=on server1,localhost:443 on server2=on server2,www.example:443=from server2"
	if strings.Join(labels, ",") != want {
		t.Errorf("servers:\n got %s\nwant %s", strings.Join(labels, ","), want)
	}
	if len(clients) != 2 || ClientLabel(clients[0]) != "client 127.0.0.1 of server1" {
		t.Errorf("clients: %d, first %q", len(clients), ClientLabel(clients[0]))
	}
	if len(failed) != 1 || !strings.HasPrefix(failed[0], "127.0.0.1 port 22 on server1: refused") {
		t.Errorf("failed: %v", failed)
	}
	if key := ServerKey(records[0]); key != "localhost:443|machine=1111111111111111" {
		t.Errorf("key %q", key)
	}

	// A record written before machine IDs were saved falls back to the name.
	old := Record{Kind: KindServer, ScannedFrom: "OldBox", Server: server("::1", "443", "")}
	if key, label := ServerKey(old), ServerLabel(old); key != "::1:443|machine=oldbox" || label != "[::1]:443 on OldBox" {
		t.Errorf("old record: %q, %q", key, label)
	}

	// One site only.
	if london := BySite(records, "LONDON"); len(london) != 1 || london[0].Server.Service != "london" {
		t.Errorf("BySite: %+v", london)
	}
}

func TestIsLocal(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LocalHost.": true, "app.localhost": true, "127.0.0.1": true, "127.1.2.3": true,
		"::1": true, "0.0.0.0": true, "::": true,
		"www.example": false, "10.0.0.5": false, "localhost.example.com": false, "192.0.2.1": false,
	} {
		if IsLocal(host) != want {
			t.Errorf("IsLocal(%q) = %v", host, !want)
		}
	}
}

func TestLatestHosts(t *testing.T) {
	host := func(name string) *hostreport.Report {
		return &hostreport.Report{Mode: "host", Machine: hostreport.Machine{HostName: name}}
	}
	server1 := Origin{Name: "server1", ID: "1111111111111111", IDSource: IDFromSystem}
	server2 := Origin{Name: "server2", ID: "2222222222222222", IDSource: IDFromSystem}
	older := NewHostRecord(host("old name"), server1, "")
	older.SavedAt = older.SavedAt.Add(-time.Hour)
	records := []Record{
		older,
		NewHostRecord(host("server1"), server1, ""),       // the same machine, rescanned
		NewHostRecord(host("server2"), server2, "london"), // another machine
	}
	_, _, hosts, _ := Latest(records)
	labels := []string{}
	for _, h := range hosts {
		labels = append(labels, HostKey(h)+"="+HostLabel(h))
	}
	want := "machine=1111111111111111=server1,site=london|machine=2222222222222222=server2 at london"
	if strings.Join(labels, ",") != want {
		t.Errorf("hosts:\n got %s\nwant %s", strings.Join(labels, ","), want)
	}
}

// Records added to a file that PowerShell saved as UTF-16 would be lost, so
// CheckWritable refuses it, and leaves it as it was.
func TestCheckWritableRefusesUTF16(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saved.jsonl")
	saved := []byte{0xFF, 0xFE, '{', 0, '}', 0}
	if err := os.WriteFile(path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(path); err == nil || !strings.Contains(err.Error(), "UTF-16") {
		t.Errorf("got %v, want an error about UTF-16", err)
	}
	if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, saved) {
		t.Errorf("the file changed to %q (%v)", now, err)
	}
}

// CheckWritable finds a bad path before a scan, adds nothing, and a new
// results file is private to its owner.
func TestCheckWritable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.jsonl")
	if err := CheckWritable(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Errorf("the check should leave an empty file: %v %v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("a new results file should be 0600, not %v", info.Mode().Perm())
	}
	if err := CheckWritable(filepath.Join(dir, "no", "such", "folder", "r.jsonl")); err == nil {
		t.Error("a path in a missing folder should fail")
	}
}

// TestRecordFormat checks that a new record says its format and version,
// that a record from before formats were numbered counts as format 1, and
// that a file from a newer format is read with one warning.
func TestRecordFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	Append(path, NewErrorRecord("a.example", "443", errors.New("refused"), laptop, ""))
	file, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	file.WriteString(`{"record":"error","saved_at":"2026-12-01T10:00:00Z","target":{"host":"old.example","port":"22"},"error":"refused"}` + "\n")
	file.Close()

	records, warnings, err := Read(path)
	if err != nil || len(warnings) > 0 || len(records) != 2 {
		t.Fatalf("records %d, warnings %v, error %v", len(records), warnings, err)
	}
	if r := records[0]; r.Format != CurrentFormat || r.ClavesightVersion == "" {
		t.Errorf("new record: format %d, version %q", r.Format, r.ClavesightVersion)
	}
	if r := records[1]; r.Format != 0 || r.FormatOf() != 1 {
		t.Errorf("old record: format %d, FormatOf %d, want 0 and 1", r.Format, r.FormatOf())
	}

	// Two records from a newer format: read, with one warning for the file.
	file, _ = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	for range 2 {
		file.WriteString(`{"record":"error","format":99,"saved_at":"2027-06-01T10:00:00Z","target":{"host":"new.example","port":"22"},"error":"refused"}` + "\n")
	}
	file.Close()
	records, warnings, _ = Read(path)
	if len(records) != 4 || len(warnings) != 1 || !strings.Contains(warnings[0], "newer Clavesight (record format 99") {
		t.Errorf("records %d, warnings %v", len(records), warnings)
	}
}

// TestUnknownFields checks that what a newer version added is pointed out
// once, and that nothing is said about an older release's records, which
// hold fields since removed.
func TestUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	lines := `{"record":"error","saved_at":"2026-12-01T10:00:00Z","gone":1,"target":{"host":"old.example","port":"22"},"error":"refused"}
{"record":"error","format":4,"clavesight_version":"v9.0.0","saved_at":"2027-06-01T10:00:00Z","target":{"host":"a.example","port":"22","zone":"x"},"error":"refused"}
{"record":"error","format":4,"clavesight_version":"v9.0.0","saved_at":"2027-06-01T10:00:00Z","shiny":true,"target":{"host":"b.example","port":"22"},"error":"refused"}
{"record":"network","format":4,"saved_at":"2027-06-01T10:00:00Z"}
`
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	records, warnings, err := Read(path)
	if err != nil || len(records) != 3 || len(warnings) != 2 {
		t.Fatalf("records %d, warnings %q, error %v", len(records), warnings, err)
	}
	if !strings.Contains(warnings[0], `kind of record ("network")`) {
		t.Errorf("kind warning = %q", warnings[0])
	}
	if !strings.Contains(warnings[1], `("zone", written by v9.0.0)`) {
		t.Errorf("field warning = %q", warnings[1])
	}
}

// TestFormatThreeSpellings: a record is written with its port as a number,
// and a record of format 2, which wrote the port as text, is read the same.
func TestFormatThreeSpellings(t *testing.T) {
	var written strings.Builder
	if err := WriteLine(&written, NewErrorRecord("a.example", "443", errors.New("refused"), laptop, "")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(written.String(), `"format":4`) || !strings.Contains(written.String(), `"target":{"host":"a.example","port":443}`) {
		t.Errorf("a new record is not format 4 with a numeric port: %s", written.String())
	}
	path := filepath.Join(t.TempDir(), "results.jsonl")
	data := written.String() +
		`{"record":"error","format":2,"saved_at":"2026-12-01T10:00:00Z","target":{"host":"a.example","port":"443"},"error":"refused"}` + "\n" +
		`{"record":"error","format":2,"saved_at":"2026-12-01T10:00:00Z","target":{"host":"b.example","port":""},"error":"refused"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	records, warnings, err := Read(path)
	if err != nil || len(warnings) > 0 || len(records) != 3 {
		t.Fatalf("records %d, warnings %v, error %v", len(records), warnings, err)
	}
	if records[0].Target.Port != 443 || records[1].Target.Port != 443 || records[2].Target.Port != 0 {
		t.Errorf("ports: %d, %d, %d", records[0].Target.Port, records[1].Target.Port, records[2].Target.Port)
	}
}

// TestEmptyListsAreWrittenAsLists: format 3 writes null only for a value that
// is not known, so a list with nothing in it is [] and never null.
func TestEmptyListsAreWrittenAsLists(t *testing.T) {
	var written strings.Builder
	if err := WriteLine(&written, NewHostRecord(&hostreport.Report{Mode: "host"}, laptop, "")); err != nil {
		t.Fatal(err)
	}
	line := written.String()
	for _, want := range []string{`"packages":[]`, `"libraries":[]`, `"notes":[]`} {
		if !strings.Contains(line, want) {
			t.Errorf("the record lacks %s: %s", want, line)
		}
	}
	// And no list is left nil anywhere in the record.
	record := NewHostRecord(&hostreport.Report{Mode: "host", Libraries: []softwarereport.Library{{}}}, laptop, "")
	if path := nilList("record", reflect.ValueOf(record.Host)); path != "" {
		t.Errorf("a list is nil: %s", path)
	}
}

// nilList gives the path of the first nil list found in v, "" if none.
func nilList(path string, v reflect.Value) string {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			return nilList(path, v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				if found := nilList(path+"."+v.Type().Field(i).Name, v.Field(i)); found != "" {
					return found
				}
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return ""
		}
		if v.IsNil() {
			return path
		}
		for i := 0; i < v.Len(); i++ {
			if found := nilList(path+"[]", v.Index(i)); found != "" {
				return found
			}
		}
	}
	return ""
}

// TestNumbersAreAlwaysWritten: format 3 writes every number and yes or no,
// so that a missing one never has to be read as 0 or false (docs/SCHEMA.md).
func TestNumbersAreAlwaysWritten(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(kind reflect.Type) {
		switch kind.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(kind.Elem())
		case reflect.Struct:
			if seen[kind] {
				return
			}
			seen[kind] = true
			for i := 0; i < kind.NumField(); i++ {
				field := kind.Field(i)
				name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
				if !field.IsExported() || name == "-" {
					continue
				}
				value := field.Type.Kind()
				number := value >= reflect.Bool && value <= reflect.Float64
				// format is left out only by releases that had no formats.
				if number && strings.Contains(options, "omitempty") && !(kind == reflect.TypeOf(Record{}) && name == "format") {
					t.Errorf("%s.%s can be left out of a record", kind.Name(), field.Name)
				}
				walk(field.Type)
			}
		}
	}
	walk(reflect.TypeOf(Record{}))
}

// TestRecordAndRunIDs: each record has its own ID, the records of one run
// share a run ID, and both come back from the file.
func TestRecordAndRunIDs(t *testing.T) {
	first := NewHostRecord(&hostreport.Report{Mode: "host"}, laptop, "")
	second := NewHostRecord(&hostreport.Report{Mode: "host"}, laptop, "")
	for _, id := range []string{first.RecordID, first.RunID} {
		if _, err := uuid.Parse(id); err != nil {
			t.Errorf("%q is not a UUID: %v", id, err)
		}
	}
	if first.RecordID == second.RecordID {
		t.Error("two records have one record ID")
	}
	if first.RunID != second.RunID {
		t.Error("two records of one run have different run IDs")
	}

	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := Append(path, first); err != nil {
		t.Fatal(err)
	}
	read, warnings, err := Read(path)
	if err != nil || len(warnings) != 0 || len(read) != 1 {
		t.Fatalf("read %d records, warnings %v, error %v", len(read), warnings, err)
	}
	if read[0].RecordID != first.RecordID || read[0].RunID != first.RunID {
		t.Errorf("read back %q and %q", read[0].RecordID, read[0].RunID)
	}
}

// TestLocalNamesAndPrivateAddresses: a host that means something only on its
// own network is told apart by the scanning machine, or by the site if one
// was given; a public one is the same server from anywhere.
func TestLocalNamesAndPrivateAddresses(t *testing.T) {
	key := func(host, machine, site string) string {
		return ServerKey(Record{MachineID: machine, Site: site,
			Server: &netreport.Server{Target: netreport.Target{Host: host, Port: scalar.ParsePort("443")}}})
	}
	for _, host := range []string{"web01", "WEB01.", "web01.local", "10.0.0.5", "172.16.1.1", "192.168.1.1",
		"169.254.1.1", "100.64.0.10", "fd00::1", "fe80::1%eth0", "::ffff:10.0.0.5"} {
		if key(host, "a", "") == key(host, "b", "") {
			t.Errorf("%s: two machines' scans are one server", host)
		}
		if key(host, "a", "london") != key(host, "b", "london") {
			t.Errorf("%s: two machines' scans at one site are two servers", host)
		}
		if key(host, "a", "london") == key(host, "a", "leeds") {
			t.Errorf("%s: two sites are one server", host)
		}
	}
	for _, host := range []string{"www.example.com", "example.com.", "8.8.8.8", "100.128.0.1", "2001:db8::1"} {
		if key(host, "a", "") != key(host, "b", "") {
			t.Errorf("%s: two machines' scans are two servers", host)
		}
	}
	// The machine itself stays the machine itself, whatever the site.
	if key("localhost", "a", "london") == key("localhost", "b", "london") {
		t.Error("localhost on two machines is one server")
	}
}

// TestTransport: a server over UDP is not filed with one over TCP on the
// same port (legacy_test.go has the records that did not say which).
func TestTransport(t *testing.T) {
	server := func(protocol, service, transport string) Record {
		return NewServerRecord(&netreport.Server{
			Target:   netreport.Target{Host: "vpn.example.com", Port: scalar.ParsePort("443"), Transport: transport},
			Protocol: protocol, Service: service,
		}, laptop, "")
	}
	web := ServerKey(server("tls", "HTTPS", "tcp"))
	for _, udp := range []Record{
		server("tls", "OpenVPN over UDP (TLS control channel)", "udp"),
	} {
		if key := ServerKey(udp); key != web+"/udp/tls" {
			t.Errorf("key %q, want %q", key, web+"/udp/tls")
		}
		if key, want := ServerKey(server("ike", "IKE", "")), web+"/udp/ike"; key != want {
			t.Errorf("key %q, want %q", key, want) // UDP, though the record does not say
		}
		if label := ServerLabel(udp); label != "vpn.example.com:443 over UDP" {
			t.Errorf("label %q", label)
		}
	}
	for _, tcp := range []Record{
		server("tls", "HTTPS", ""),
		server("tls", "OpenVPN over TCP (TLS control channel)", "tcp"),
	} {
		if key := ServerKey(tcp); key != web {
			t.Errorf("key %q, want %q", key, web)
		}
	}
}

// One decode finds an unknown field and what follows a record, as two did.
func TestDecodeRecord(t *testing.T) {
	for _, c := range []struct {
		line, unknown string
		fails         bool
	}{
		{`{"record":"error","format":3}`, "", false},
		{`{"record":"error","format":3,"new_thing":1,"site":"a"}`, "new_thing", false},
		{`{"record":"error"} {"record":"error"}`, "", true},
		{`{"record":"error"}x`, "", true},
		{`{"record":`, "", true},
	} {
		for _, look := range []bool{true, false} {
			record, unknown, err := decodeRecord([]byte(c.line+"\n"), look)
			if (err != nil) != c.fails {
				t.Errorf("%s: %v", c.line, err)
			}
			if want := map[bool]string{true: c.unknown}[look]; unknown != want {
				t.Errorf("%s: unknown %q, want %q", c.line, unknown, want)
			}
			if !c.fails && record.Kind != KindError {
				t.Errorf("%s: kind %q", c.line, record.Kind)
			}
			if c.unknown != "" && record.Site != "a" {
				t.Errorf("%s: a field after the unknown one was lost", c.line)
			}
		}
	}
}

// v0.6.0 and v0.6.1 saved what it would take to make an IPsec connection
// ready. Finding a field that has since gone, in a record of an earlier format,
// does not mean the file is a newer one's. In one of this format it does.
func TestRetiredFields(t *testing.T) {
	const old = `{"record":"host","format":3,"host_report":{"vpn":{"ipsec":[{"software":"strongSwan","name":"office","fix":"settings","proposals":"aes256"}]}}}`
	for _, test := range []struct{ line, warning string }{
		{old, ""},
		{strings.Replace(strings.Replace(old, `"format":3`, `"format":4`, 1), `"fix":"settings",`, "", 1), ""},
		{strings.Replace(old, `"aes256"`, `"aes256","older":1`, 1), ""},
		{strings.Replace(strings.Replace(old, `"format":3`, `"format":4`, 1), `"aes256"`, `"aes256","brand_new":1`, 1), "fix"},
	} {
		path := filepath.Join(t.TempDir(), "old.jsonl")
		if err := os.WriteFile(path, []byte(test.line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		records, warnings, err := Read(path)
		if err != nil || len(records) != 1 || records[0].Host.VPN.IPsec[0].Proposals != "aes256" {
			t.Fatalf("got %+v, %v, %v", records, warnings, err)
		}
		got := strings.Join(warnings, "; ")
		if (test.warning == "") != (got == "") || !strings.Contains(got, test.warning) {
			t.Errorf("warnings %q, want one naming %q", got, test.warning)
		}
	}
}
