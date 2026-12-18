package results

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/scalar"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// findFixtures is a small set of newest records: two servers on one host,
// a client and a machine.
func findFixtures() (servers, clients, hosts []Record) {
	server := func(host, port string) Record {
		return Record{Kind: KindServer, Server: &netreport.Server{Target: netreport.Target{Host: host, Port: scalar.ParsePort(port)}}}
	}
	servers = []Record{server("www.example.com", "443"), server("www.example.com", "22"), server("db.example.com", "5432")}
	clients = []Record{{Kind: KindClient, ScannedFrom: "laptop1", Client: &netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}}}
	hosts = []Record{{Kind: KindHost, MachineID: "3f2a9c0d41b7e865", Host: &hostreport.Report{Machine: hostreport.Machine{HostName: "Web01"}}}}
	return servers, clients, hosts
}

func TestFindByEachName(t *testing.T) {
	servers, clients, hosts := findFixtures()
	for name, wantKind := range map[string]string{
		"www.example.com:443": KindServer,
		"DB.example.com":      KindServer, // case is ignored; the host alone is enough when only one
		"192.0.2.9":           KindClient,
		"web01":               KindHost,
		"host Web01":          KindHost,
		"3f2a9c0d41b7e865":    KindHost,
	} {
		records, err := FindAll(servers, clients, hosts, name)
		if err != nil || len(records) != 1 || records[0].Kind != wantKind {
			t.Errorf("FindAll %q = %d records, error %v; want one of kind %q", name, len(records), err, wantKind)
		}
	}
}

func TestFindErrors(t *testing.T) {
	servers, clients, hosts := findFixtures()
	for name, want := range map[string]string{
		"":       "needs the name",
		"nosuch": "no result is named",
	} {
		_, err := FindAll(servers, clients, hosts, name)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("FindAll %q: error %v, want one containing %q", name, err, want)
		}
	}
	// The error lists what the file holds, so the person can pick.
	_, err := FindAll(servers, clients, hosts, "nosuch")
	if !strings.Contains(err.Error(), "www.example.com:443") || !strings.Contains(err.Error(), "host Web01") {
		t.Errorf("the error should list the choices: %v", err)
	}
}

// TestFindAllMatches checks that a name that fits several results gives all
// of them: here one host on two ports.
func TestFindAllMatches(t *testing.T) {
	servers, clients, hosts := findFixtures()
	records, err := FindAll(servers, clients, hosts, "WWW.example.com")
	if err != nil || len(records) != 2 {
		t.Errorf("FindAll = %d records, error %v; want both ports", len(records), err)
	}
}
