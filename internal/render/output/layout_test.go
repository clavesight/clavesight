package output

// This test checks the parts every report shares (the layout rules): the
// two summary lines once, the findings straight after them, and PROBLEMS
// as the last section. It covers every kind of report, so a new one, or a
// change to one, that breaks the rules is caught.

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// headings lists the section headings of a plain text report, in order: a
// line followed by a line of dashes as long as it.
func headings(text string) []string {
	lines := strings.Split(text, "\n")
	found := []string{}
	for i := 0; i+1 < len(lines); i++ {
		if lines[i] != "" && lines[i+1] == strings.Repeat("-", len(lines[i])) {
			found = append(found, lines[i])
		}
	}
	return found
}

func TestEveryReportSharesTheLayout(t *testing.T) {
	tls := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}, Problems: []string{}}
	server := func(report netreport.Server) string {
		var out strings.Builder
		if err := WriteText(list.All(), &out, &report); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	client := func(report *netreport.Client) string {
		var out strings.Builder
		if err := WriteClientText(list.All(), &out, report); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	host := func() string {
		var out strings.Builder
		if err := WriteHostText(list.All(), &out, &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{}, Problems: []string{}}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	tlsClient := baseClientReport()
	tlsClient.TLS = &tlsreport.ClientReport{Problems: []string{}}
	sshClient := baseClientReport()
	sshClient.SSH = &sshreport.ClientReport{Problems: []string{}}
	ikeClient := baseClientReport()
	ikeClient.IKE = &ikereport.ClientReport{Version: "IKEv2", Problems: []string{}}

	reports := map[string]string{
		"TLS server": server(netreport.Server{TLS: tls}),
		"SSH server": server(netreport.Server{SSH: &sshreport.Report{Problems: []string{}}}),
		"IKE server": server(netreport.Server{IKE: &ikereport.Report{Problems: []string{}}}),
		"VNC server": server(netreport.Server{VNC: &vncreport.Report{Problems: []string{}}, TLS: tls}),
		"Oracle Net": server(netreport.Server{Oracle: &oraclereport.Report{ListenerDetected: true}}),
		"PPTP":       server(netreport.Server{PPTP: &pptpreport.Report{ServerDetected: true}}),
		"TLS client": client(tlsClient),
		"SSH client": client(sshClient),
		"IKE client": client(ikeClient),
		"host":       host(),
	}
	for name, text := range reports {
		if strings.Count(text, "Harvest now, decrypt later:") != 1 || strings.Count(text, "Post-quantum status:") != 1 {
			t.Errorf("%s: the two summary lines should be there once:\n%s", name, text)
		}
		found := headings(text)
		if len(found) == 0 {
			t.Errorf("%s: no headings:\n%s", name, text)
			continue
		}
		// The findings come straight after the summary lines, the good
		// ones first. The host report is the one exception (DESIGN: its
		// findings are shown in each section, and DISK SEARCH comes first).
		first := "COMPLIANT FINDINGS"
		if name == "host" {
			first = "DISK SEARCH"
		}
		if found[0] != first {
			t.Errorf("%s: the first section is %q, want %q (sections: %v)", name, found[0], first, found)
		}
		if name != "host" && (len(found) < 2 || found[1] != "NON-COMPLIANT FINDINGS") {
			t.Errorf("%s: NON-COMPLIANT FINDINGS should come second (sections: %v)", name, found)
		}
		if summary := strings.Index(text, "Post-quantum status:"); summary > strings.Index(text, found[0]) {
			t.Errorf("%s: the summary lines should come before the first section", name)
		}
		if last := found[len(found)-1]; last != "PROBLEMS" {
			t.Errorf("%s: the last section is %q, want PROBLEMS (sections: %v)", name, last, found)
		}
		for _, heading := range found {
			for _, protocol := range []string{"VNC", "TLS ", "SSH ", "IKE "} {
				if strings.HasPrefix(heading, protocol) && heading != "TLS AND SSH SOFTWARE" {
					t.Errorf("%s: heading %q starts with a protocol's name", name, heading)
				}
			}
		}
	}
}
