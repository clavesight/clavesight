package cbom

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// In an environment CBOM each machine depends on components of its own for
// its services' settings and for what its services accepted, although the
// service and the port are the same on both.
func TestEnvironmentServices(t *testing.T) {
	machine := func(id, group string) results.Record {
		return results.Record{Kind: "host", MachineID: id, Host: &hostreport.Report{
			Machine: hostreport.Machine{HostName: "web" + id, OS: "linux"},
			ServiceSettings: []servicereport.Setting{{Service: "nginx", Programs: []string{"nginx"},
				File: "/etc/nginx/nginx.conf", Line: 3, Name: "ssl_ecdh_curve", Value: group}},
			ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
				{Port: 443, Programs: []string{"nginx"}, TLS: &tlsreport.Report{
					ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
					KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{{Name: group, Primitives: []string{group}}}},
				}},
				{Port: 3306, Programs: []string{"mariadbd"}, NotChecked: "a reason"},
			}},
		}}
	}
	bom := BuildEnvironment(list.All(), nil, nil, []results.Record{machine("1", "X25519"), machine("2", "P-384")}, nil, "results.jsonl")

	properties := map[string][]Property{}
	for _, c := range bom.Components {
		properties[c.BOMRef] = c.Properties
	}
	for id, group := range map[string]string{"1": "X25519", "2": "P-384"} {
		host := "host:machine=" + id
		own := []string{}
		for _, d := range bom.Dependencies {
			if d.Ref == host {
				own = d.DependsOn
			}
		}
		setting := "service-settings:machine=" + id + ":nginx"
		protocol := "protocol:" + host + ":service:443:TLS 1.3"
		for _, ref := range []string{setting, protocol} {
			if _, found := properties[ref]; !found || !slices.Contains(own, ref) {
				t.Errorf("machine %s: %q is missing or not depended on (depends on %v)", id, ref, own)
			}
		}
		want := Property{"clavesight:tls-setting", "ssl_ecdh_curve " + group + " (/etc/nginx/nginx.conf line 3)"}
		if !slices.Contains(properties[setting], want) {
			t.Errorf("machine %s: settings %v, want %v", id, properties[setting], want)
		}
		notChecked := Property{"clavesight:listening-port-not-checked", "3306 (mariadbd): a reason"}
		if !slices.Contains(properties[host], notChecked) {
			t.Errorf("machine %s: properties %v, want %v", id, properties[host], notChecked)
		}
	}
}
