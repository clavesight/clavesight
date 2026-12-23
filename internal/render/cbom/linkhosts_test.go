package cbom

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func TestLinkHosts(t *testing.T) {
	host := func(id, site string, addresses ...string) results.Record {
		return results.Record{Kind: results.KindHost, MachineID: id, Site: site, Host: &hostreport.Report{Mode: "host",
			Machine: hostreport.Machine{HostName: "box-" + id, OS: "linux", MachineID: id, Addresses: addresses}}}
	}
	hosts := []results.Record{
		host("1", "", "10.0.0.5", "172.17.0.1"),
		host("2", "", "10.0.0.6", "172.17.0.1"),
		host("3", "london", "10.0.0.7"),
		host("4", "", "192.168.122.1"),
	}
	server := func(name, address, site, from string) results.Record {
		report := baseReport()
		report.Target = netreport.Target{Host: name, Port: 443, IPAddress: address}
		return results.Record{Kind: results.KindServer, Site: site, MachineID: from, Server: report}
	}
	hosts[3].Host.Machine.InternalAddresses = []string{"192.168.122.1"}
	servers := []results.Record{
		server("web", "10.0.0.5", "", "9"),        // by address
		server("localhost", "127.0.0.1", "", "2"), // scanned from machine 2 itself
		server("shared", "172.17.0.1", "", "9"),   // two machines have it
		server("other", "10.0.0.7", "", "9"),      // that address, but at another site
		server("london", "10.0.0.7", "London", "9"),
		server("bridge-here", "172.17.0.1", "", "2"),    // shared, but scanned from machine 2
		server("bridge-away", "192.168.122.1", "", "9"), // inside machine 4, scanned from elsewhere
		server("bridge-own", "192.168.122.1", "", "4"),
	}
	bom := BuildEnvironment(list.All(), servers, nil, hosts, nil, "results.jsonl")

	for i, want := range []string{"host:machine=1", "host:machine=2", "", "", "host:site=london|machine=3",
		"host:machine=2", "", "host:machine=4"} {
		ref := "server:" + results.ServerKey(servers[i])
		got := ""
		for _, d := range bom.Dependencies {
			if d.Ref == ref {
				for _, to := range d.DependsOn {
					if strings.HasPrefix(to, "host:") {
						got = to
					}
				}
			}
		}
		if got != want {
			t.Errorf("%s: linked to %q, want %q", ref, got, want)
		}
	}
	shared := slices.IndexFunc(bom.Components, func(c Component) bool { return c.BOMRef == "server:"+results.ServerKey(servers[2]) })
	if got := property(bom.Components[shared], "clavesight:runs-on"); !strings.Contains(got, "several hosts (box-1, box-2)") {
		t.Errorf("shared address: %q", got)
	}
	if !slices.Contains(bom.Metadata.Properties, Property{"clavesight:servers-linked-to-hosts", "5 of 8"}) {
		t.Errorf("metadata: %v", bom.Metadata.Properties)
	}
}

// TestLinkClients: a client is linked to the machine that has its address, and
// the link says how it was found. With no machines scanned, nothing is said.
func TestLinkClients(t *testing.T) {
	client := baseClientReport()
	client.Client.IPAddress = "10.0.0.5"
	clients := []results.Record{{Kind: results.KindClient, Client: client}}
	servers := []results.Record{{Kind: results.KindServer, Server: baseReport()}}
	host := machineRecord("web1", hostreport.Report{})
	host.Host.Machine.Addresses = []string{"10.0.0.5"}
	ref := "client:" + results.ClientKey(clients[0])

	components, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), servers, clients, []results.Record{host}, nil, "r.jsonl"))
	if !slices.Contains(dependsOn[ref], "host:machine=web1") || !strings.HasPrefix(property(components[ref], "clavesight:runs-on"), "host:machine=web1 (") {
		t.Errorf("client: depends on %v, %v", dependsOn[ref], components[ref].Properties)
	}
	bom := BuildEnvironment(list.All(), servers, clients, nil, nil, "r.jsonl")
	components, _, _ = environmentParts(t, bom)
	if hasProperty(components[ref].Properties, "clavesight:runs-on") || hasProperty(bom.Metadata.Properties, "clavesight:servers-linked-to-hosts") {
		t.Errorf("no machines: %v, %v", components[ref].Properties, bom.Metadata.Properties)
	}
}

// TestLocalByNameOrAddress: a server scanned as "localhost", or by a loopback
// address under another name, runs on the machine that scanned it.
func TestLocalByNameOrAddress(t *testing.T) {
	for name, target := range map[string]netreport.Target{"by name": {Host: "localhost", Port: 443}, "by address": {Host: "myself", Port: 443, IPAddress: "127.0.1.1"}} {
		server := baseReport()
		server.Target = target
		record := results.Record{Kind: results.KindServer, MachineID: "web1", Server: server}
		_, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), []results.Record{record}, nil, []results.Record{machineRecord("web1", hostreport.Report{})}, nil, "r.jsonl"))
		if got := dependsOn["server:"+results.ServerKey(record)]; !slices.Contains(got, "host:machine=web1") {
			t.Errorf("%s: depends on %v", name, got)
		}
	}
}
