package gnutlssettings

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// noRSA fails suites with no forward secrecy.
type noRSA struct{ subject.Classifier }

func (noRSA) ClassifyAs(_, _, _ string, primitives []string) judgement.Verdict {
	if slices.Contains(primitives, "RSA-key-transport") {
		return judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{{Primitives: []string{"RSA-key-transport"}, Text: "bad"}}}
	}
	return judgement.Verdict{Classification: judgement.Compliant}
}

// noting keeps the findings.
type noting struct {
	subject.HostFindings
	found *[]string
}

func (noting) Judge(string, string, judgement.Verdict) {}
func (n noting) NoteAbout(item, problem string, _ judgement.Verdict) {
	*n.found = append(*n.found, item+": "+problem)
}

// Each file is judged where it is read, but for that of a crypto policy.
func TestCiphersOfFiles(t *testing.T) {
	const allows = ": allows 2 cipher suites, such as TLS_RSA_WITH_AES_256_GCM_SHA384"
	const setting = "GnuTLS setting `default-priority-string` in "
	weak := []string{"default-priority-string = SECURE256"}
	for name, test := range map[string]struct {
		report hostreport.Report
		want   string
	}{
		"the system's":         {hostreport.Report{GnuTLSConfig: &gnutlsreport.Config{Path: "/a", Settings: weak}}, setting + "/a" + allows},
		"says nothing on them": {hostreport.Report{GnuTLSConfig: &gnutlsreport.Config{Path: "/a", Settings: []string{"default-priority-string = NORMAL"}}}, ""},
		"not read by this one": {hostreport.Report{GnuTLSConfig: &gnutlsreport.Config{Path: "/a", Settings: weak, SystemDefault: true}}, ""},
		"a program's": {hostreport.Report{RunningGnuTLSConfigs: []gnutlsreport.Config{{Path: "/r", Settings: []string{"@SYSTEM = SECURE256"}, SystemDefault: true}}},
			"GnuTLS setting `SYSTEM` in /r" + allows},
		"a container's":   {hostreport.Report{ContainerGnuTLSConfigs: []gnutlsreport.InContainers{{Path: "/c", Container: "Docker container web", Settings: weak}}}, setting + "/c in Docker container web" + allows},
		"a crypto policy": {hostreport.Report{ContainerGnuTLSConfigs: []gnutlsreport.InContainers{{Path: "/c", Settings: weak, SystemDefault: true}}}, ""},
	} {
		found := []string{}
		Subject{}.Judge(&test.report, noRSA{}, noting{found: &found})
		if got := strings.Join(found, "; "); got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, test.want)
		}
	}
}
