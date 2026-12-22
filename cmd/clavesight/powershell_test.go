package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
)

// savedByPowerShell gives the two ways Windows PowerShell 5.1 saves what a
// program printed: with ">", and with "| Out-File -Encoding utf8". Both end
// lines the Windows way.
func savedByPowerShell(text string) map[string][]byte {
	text = "\uFEFF" + strings.ReplaceAll(text, "\n", "\r\n")
	redirected := []byte{}
	for _, unit := range utf16.Encode([]rune(text)) {
		redirected = binary.LittleEndian.AppendUint16(redirected, unit)
	}
	return map[string][]byte{">": redirected, "Out-File": []byte(text)}
}

// TestFilesSavedByPowerShell follows the user guide's own steps, with the
// files as Windows PowerShell would have written them: each must be read
// back.
func TestFilesSavedByPowerShell(t *testing.T) {
	folder := t.TempDir()
	save := func(name string, data []byte) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// A results file with one server, made the usual way.
	plain := filepath.Join(folder, "plain.jsonl")
	server := &netreport.Server{Target: netreport.Target{Host: "www.example.com", Port: scalar.ParsePort("443")}, Service: "tls", TLS: &tlsreport.Report{}}
	if err := results.Append(plain, results.NewServerRecord(server, results.Origin{Name: "laptop"}, "")); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}

	policyText := runClavesight(t, "policy", "write")
	for how, data := range savedByPowerShell(policyText) {
		path := save("policy.json", data)
		var code int
		message := errorOutput(t, func() {
			printedBy(t, func() { code = run([]string{"policy", "check", path, plain}) })
		})
		if code != 0 {
			t.Errorf("a policy saved with %s: exit code %d, %s", how, code, message)
		}
	}
	for how, data := range savedByPowerShell("# servers\nwww.example.com 443\n") {
		targets, err := readTargets(save("targets.txt", data))
		if err != nil || len(targets) != 1 || targets[0].Host != "www.example.com" || targets[0].Line != 2 {
			t.Errorf("targets saved with %s: %+v, %v", how, targets, err)
		}
	}
	for how, data := range savedByPowerShell(nmapSample) {
		if entries, err := parseNmapXML(strings.NewReader(string(data)), "scan.xml"); err != nil || len(entries) == 0 {
			t.Errorf("nmap's XML saved with %s: %d entries, %v", how, len(entries), err)
		}
	}
	for how, data := range savedByPowerShell(string(record)) {
		records, warnings, err := results.Read(save("saved.jsonl", data))
		if err != nil || len(warnings) != 0 || len(records) != 1 || records[0].Server.Target.Host != "www.example.com" {
			t.Errorf("results saved with %s: %d records, warnings %q, %v", how, len(records), warnings, err)
		}
	}
}
