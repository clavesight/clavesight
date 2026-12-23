package results

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// TestMatchHost: a server is put on the machine that has its address, at the
// same site; see the rules at the top of linkhosts.go.
func TestMatchHost(t *testing.T) {
	machine := func(name, site string, internal []string, addresses ...string) Record {
		report := &hostreport.Report{}
		report.Machine.HostName = name
		report.Machine.Addresses = append(addresses, internal...)
		report.Machine.InternalAddresses = internal
		return NewHostRecord(report, Origin{Name: name, ID: name + "-id", IDSource: IDFromSystem}, site)
	}
	docker := []string{"172.17.0.1"}
	hosts := []Record{
		machine("web", "", docker, "10.0.0.5", "2001:db8::5"),
		machine("db", "", docker, "10.0.0.6"),
		machine("copy1", "", nil, "10.0.0.9"),
		machine("copy2", "", nil, "10.0.0.9"),
		machine("leeds", "Leeds", nil, "10.0.0.5"),
	}
	for _, c := range []struct {
		name, from, site, address string
		local                     bool
		host, how, why            string
	}{
		{name: "its address", from: "laptop", address: "10.0.0.5", host: "web", how: "same address 10.0.0.5"},
		{name: "IPv6 written in full", from: "laptop", address: "2001:db8:0:0:0:0:0:5", host: "web", how: "same address"},
		{name: "another site, in other capitals", from: "laptop", site: "LEEDS", address: "10.0.0.5", host: "leeds", how: "same address"},
		{name: "local", from: "db", address: "127.0.0.1", local: true, host: "db", how: "a local address, scanned from that machine"},
		{name: "local, on a machine not scanned", from: "laptop", address: "127.0.0.1", local: true},
		{name: "two machines have it", from: "laptop", address: "10.0.0.9", why: "belongs to several hosts (copy1, copy2)"},
		{name: "two have it, scanned from one", from: "copy2", address: "10.0.0.9", host: "copy2", how: "its own address 10.0.0.9, scanned from that machine"},
		{name: "inside a machine, from outside", from: "laptop", address: "172.17.0.1", why: "is on a network inside web, db, and the scan was run from another machine"},
		{name: "inside a machine, from there", from: "db", address: "172.17.0.1", host: "db", how: "its own address"},
		{name: "nobody has it", from: "laptop", address: "10.0.0.77"},
		{name: "no address", from: "laptop"},
	} {
		record := NewServerRecord(server("x.example", "443", ""), Origin{Name: c.from, ID: c.from + "-id", IDSource: IDFromSystem}, c.site)
		got := MatchHost(record, c.address, c.local, hosts)
		found := ""
		if got.Host != nil {
			found = got.Host.Host.Machine.HostName
		}
		if found != c.host || (c.how == "") != (got.How == "") || !strings.Contains(got.How, c.how) ||
			(c.why == "") != (got.Why == "") || !strings.Contains(got.Why, c.why) {
			t.Errorf("%s: host %q, how %q, why %q", c.name, found, got.How, got.Why)
		}
	}
}
