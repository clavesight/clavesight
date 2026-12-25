package opensslsettings

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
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

func TestJudgeCiphers(t *testing.T) {
	const weak, allows = "CipherString = ECDHE+AESGCM:AES128-SHA256", ": allows cipher suite AES128-SHA256"
	const start = "OpenSSL setting `CipherString` in "
	own := func(settings ...string) hostreport.Report {
		return hostreport.Report{OpenSSLConfigs: []opensslreport.Config{{Path: "/a", DefaultSettings: settings}}}
	}
	included := own(weak)
	included.OpenSSLConfigs[0].IncludedSettings = []opensslreport.IncludedSetting{{Setting: weak, Path: "/b"}}
	for name, test := range map[string]struct {
		report hostreport.Report
		want   string
	}{
		"a weak list":           {own(weak), start + "/a" + allows},
		"a good one":            {own("CipherString = ECDHE+AESGCM"), ""},
		"OpenSSL's own":         {own("CipherString = DEFAULT"), ""},
		"Debian's":              {own("CipherString = DEFAULT@SECLEVEL=2"), ""},
		"Ubuntu's":              {own("CipherString = DEFAULT:@SECLEVEL=2"), ""},
		"changed":               {own("CipherString = DEFAULT:!SHA1:!ECDHE:!DHE:!AESGCM:!AES256@SECLEVEL=2"), start + "/a" + allows},
		"TLS 1.3 only":          {own(weak, "MinProtocol = TLSv1.3"), ""},
		"TLS 1.2 too":           {own("TLS.MinProtocol = TLSv1.2", weak), start + "/a" + allows},
		"the crypto policy":     {own("CipherString = PROFILE=SYSTEM"), ""},
		"in an included file":   {included, start + "/b" + allows},
		"two libraries, a file": {hostreport.Report{OpenSSLConfigs: append(own(weak).OpenSSLConfigs, own(weak).OpenSSLConfigs...)}, start + "/a" + allows},
		"a program's":           {hostreport.Report{RunningOpenSSLConfigs: []opensslreport.RunningConfig{{Path: "/r", DefaultSettings: []string{weak}}}}, start + "/r" + allows},
		"a container's": {hostreport.Report{ContainerOpenSSLConfigs: []opensslreport.ContainerConfig{{Path: "/c", Container: "Docker container web", DefaultSettings: []string{weak}}}},
			start + "/c in Docker container web" + allows},
	} {
		found := []string{}
		Subject{}.Judge(&test.report, noRSA{}, noting{found: &found})
		if got := strings.Join(found, "; "); got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, test.want)
		}
	}
}
