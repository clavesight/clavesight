package gnutlssettings

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// A file is a part of the answer if it leaves post-quantum key exchange out, and
// otherwise a row.
func TestPartOrRow(t *testing.T) {
	for name, test := range map[string]struct {
		config    gnutlsreport.Config
		part, row string
	}{
		"offers":        {gnutlsreport.Config{Read: true, Settings: []string{"default-priority-string = NORMAL:+GROUP-X25519-MLKEM768"}}, "", "asks for ML-KEM"},
		"does not":      {gnutlsreport.Config{Read: true, Settings: []string{"default-priority-string = NORMAL"}}, "asks for no ML-KEM group, for programs that do not set their own", ""},
		"for everyone":  {gnutlsreport.Config{Read: true, Settings: []string{"disabled-version = TLS1.3"}}, "post-quantum key exchange needs", ""},
		"not read":      {gnutlsreport.Config{}, "", "and could not be read"},
		"several users": {gnutlsreport.Config{Container: "Docker container web", Programs: []string{"a", "b", "c", "d"}}, "", "and could not be read"},
	} {
		report := &hostreport.Report{RunningGnuTLSConfigs: []gnutlsreport.Config{test.config}}
		parts, rows := (Subject{}).Stacks(report), (Subject{}).Rows(report, nil, nil).Extra
		if (len(parts) == 1) != (test.part != "") || len(parts) == 1 && !strings.HasSuffix(parts[0].Why, test.part) {
			t.Errorf("%s: parts %+v", name, parts)
		}
		if (len(rows) == 1) != (test.row != "") || len(rows) == 1 && !strings.HasSuffix(rows[0].Reason, test.row) {
			t.Errorf("%s: rows %+v", name, rows)
		}
		if name == "several users" && rows[0].Name != "GnuTLS settings of a, b, c, others in Docker container web" {
			t.Errorf("name %q", rows[0].Name)
		}
		if !(Subject{}).Present(report) || len((Subject{}).MachineProperties(report)) != 1 {
			t.Errorf("%s: not present, or no property", name)
		}
	}
}

// The files of images and containers are properties too, and no parts of this subject.
func TestContainerFiles(t *testing.T) {
	report := &hostreport.Report{ContainerGnuTLSConfigs: []gnutlsreport.InContainers{{Path: "/layer/etc/gnutls/config", Read: true, Settings: []string{"@SYSTEM = NORMAL"}},
		{Path: "/etc/gnutls/config", Container: "Docker container web"}}}
	got := (Subject{}).MachineProperties(report)
	if !(Subject{}).Present(report) || len((Subject{}).Stacks(report)) != 0 || len(got) != 2 ||
		got[0].Value != "/layer/etc/gnutls/config; @SYSTEM = NORMAL" || got[1].Value != "/etc/gnutls/config in Docker container web" {
		t.Errorf("got %+v", got)
	}
}
