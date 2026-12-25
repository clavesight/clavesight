package libraries

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// GnuTLS's own file decides the answer of the system's copy. Seen with Arch's 3.8.14,
// but for the file that cannot be read.
func TestGnuTLSByItsFile(t *testing.T) {
	file := func(setting string) *gnutlsreport.Config {
		return &gnutlsreport.Config{Path: "/etc/gnutls/config", Read: true, Settings: []string{setting}}
	}
	for name, test := range map[string]struct {
		config *gnutlsreport.Config
		answer string
		why    string
	}{
		"no file":        {nil, hostreport.ReadyNo, "only when a setting asks for it"},
		"asks for it":    {file("default-priority-string = NORMAL:+GROUP-X25519-MLKEM768"), hostreport.ReadyYes, "`/etc/gnutls/config` asks for it"},
		"does not":       {file("default-priority-string = NORMAL"), hostreport.ReadyNo, "`/etc/gnutls/config` asks for no ML-KEM group"},
		"TLS 1.3 off":    {file("disabled-version = TLS1.3"), hostreport.ReadyNo, "`/etc/gnutls/config` switches TLS 1.3 off"},
		"cannot be read": {&gnutlsreport.Config{Path: "/etc/gnutls/config"}, hostreport.ReadyUnknown, "could not be read"},
	} {
		part := subject.StackPart{}
		gnuTLSByItsFile(test.config, &part)
		if part.PostQuantum != test.answer || !strings.Contains(part.Why, test.why) {
			t.Errorf("%s: %s, %s", name, part.PostQuantum, part.Why)
		}
	}
}
