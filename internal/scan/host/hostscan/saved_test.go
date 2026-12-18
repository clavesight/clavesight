package hostscan

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A record holds no post-quantum answers, and reading it back works out the
// ones the scan gave.
func TestSavedAnswersAreWorkedOutAgain(t *testing.T) {
	report := &hostreport.Report{
		FIPSMode:       scalar.No,
		ReadinessFacts: &hostreport.ReadinessFacts{},
		Packages:       []hostreport.Package{{Name: "libreswan", Version: "5.4.1-1.el10"}},
		Certificates:   []hostreport.MachineCertificate{{Subject: "CN=a", SelfSigned: true}},
		VPN: &hostreport.VPNSettings{
			IPsec: []hostreport.IPsecConnection{
				{Software: "strongSwan", Name: "a", IKEVersion: "IKEv2", ESPProposals: []string{}, KeyExchange: []ikereport.AlgorithmReport{}, Proposals: "aes256gcm16-prfsha384-mlkem768!"},
				{Software: "Libreswan", Name: "b", IKEVersion: "IKEv2", ESPProposals: []string{}, KeyExchange: []ikereport.AlgorithmReport{}, Proposals: "aes256-sha2;dh19+mlkem768"},
			},
			WireGuard: []hostreport.WireGuardTunnel{{Name: "wg0", KeyExchange: []hostreport.Algorithm{}, Peers: 2, PeersWithPresharedKey: 1}, {Name: "wg1", KeyExchange: []hostreport.Algorithm{}}},
		},
	}
	report.PQReadiness = readiness.Assess(list.All(), report)
	for _, answer := range []string{report.Certificates[0].PostQuantum, report.VPN.IPsec[0].Why, report.VPN.IPsec[1].Fix, report.VPN.WireGuard[0].Why} {
		if answer == "" {
			t.Fatal("the assessment left an answer empty")
		}
	}

	record := results.NewHostRecord(report, results.Origin{}, "")
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"post_quantum"`, `"why"`, `"fix"`, `"pq_readiness"`} {
		if strings.Contains(string(data), field) {
			t.Errorf("the record holds %s", field)
		}
	}
	if report.Certificates[0].PostQuantum == "" || report.VPN.IPsec[0].Why == "" {
		t.Error("making a record blanked the report's own answers")
	}

	var read results.Record
	if err := json.Unmarshal(data, &read); err != nil {
		t.Fatal(err)
	}
	readiness.AssessSaved(list.All(), read.Host)
	for _, pair := range [][2]any{
		{read.Host.Certificates[0].PostQuantum, report.Certificates[0].PostQuantum},
		{read.Host.Certificates[0].Why, report.Certificates[0].Why},
		{read.Host.VPN.IPsec, report.VPN.IPsec},
		{read.Host.VPN.WireGuard, report.VPN.WireGuard},
		{read.Host.PQReadiness.Parts, report.PQReadiness.Parts},
	} {
		got, _ := json.Marshal(pair[0])
		want, _ := json.Marshal(pair[1])
		if string(got) != string(want) {
			t.Errorf("read back %s, the scan said %s", got, want)
		}
	}
}

// A field that looks like an answer must either be left out of records
// (Report.Facts), and be listed here as such, or be something only the
// scanned machine could say.
func TestNoNewAnswerFields(t *testing.T) {
	allowed := map[string]bool{
		// Left out of records.
		"MachineCertificate.PostQuantum": true, "MachineCertificate.Why": true,
		"IPsecConnection.PostQuantum": true, "IPsecConnection.Why": true, "IPsecConnection.Fix": true,
		"WireGuardTunnel.PostQuantum": true, "WireGuardTunnel.Why": true,
		"PQPart.PostQuantum": true, "PQPart.Why": true, "PQPart.Fix": true, // inside pq_readiness
		// Facts.
		"SSHClientOverride.PostQuantum": true, // the setting names a post-quantum exchange
		"DotNetProgram.Why":             true, // what the program's own files say
	}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(t_ reflect.Type) {
		switch t_.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(t_.Elem())
		case reflect.Struct:
			if seen[t_] {
				return
			}
			seen[t_] = true
			for i := 0; i < t_.NumField(); i++ {
				field := t_.Field(i)
				name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
				if !field.IsExported() || name == "-" {
					continue
				}
				if (name == "post_quantum" || name == "why" || name == "fix") && !allowed[t_.Name()+"."+field.Name] {
					t.Errorf("%s.%s looks like an answer: records hold facts only", t_.Name(), field.Name)
				}
				walk(field.Type)
			}
		}
	}
	walk(reflect.TypeOf(results.Record{}))
}
