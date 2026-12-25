package libraries

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// The answer of a GnuTLS in two images, one made from the other, by the settings file of
// each. Tried 2026-12-25 with Arch's 3.8.14 in Docker, by connecting to gnutls-serv.
func TestGnuTLSInImages(t *testing.T) {
	const asks, not = "default-priority-string = NORMAL:+GROUP-X25519-MLKEM768", "default-priority-string = NORMAL"
	const off = "disabled-version = TLS1.3"
	const lib, web = "/usr/lib", "Docker container web"
	base, top := []string{baseLayer}, []string{baseLayer, topLayer}
	file := func(setting string, images ...[]string) gnutlsreport.InContainers {
		return gnutlsreport.InContainers{Path: images[len(images)-1][len(images[len(images)-1])-1] + "/etc/gnutls/config", Images: images, Read: true, Settings: []string{setting}}
	}
	mounted := func(setting string) gnutlsreport.InContainers {
		return gnutlsreport.InContainers{Path: "/etc/gnutls/config", Container: web, Read: true, Settings: []string{setting}, Libraries: []string{baseLayer + lib + "/libgnutls.so.30"}}
	}
	unread := file(asks, base, top)
	unread.Read, unread.Settings = false, nil
	const yes, no, unknown = hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	for _, test := range []struct {
		name    string
		folder  string
		configs []gnutlsreport.InContainers
		answer  string
		why     string
		images  string // the answers in the images, if they differ
		parts   int    // of containers
	}{
		{"not looked for", lib, nil, unknown, "are not read", "", 0},
		{"no file", lib, []gnutlsreport.InContainers{}, no, "only when a setting asks for it", "", 0},
		{"both ask", lib, []gnutlsreport.InContainers{file(asks, base, top)}, yes, "`/etc/gnutls/config` asks for it", "", 0},
		{"Debian's folder", "/usr/lib/x86_64-linux-gnu", []gnutlsreport.InContainers{file(asks, base, top)}, yes, "asks for it", "", 0},
		{"a program's own copy", "/opt/app/lib", []gnutlsreport.InContainers{file(asks, base, top)}, unknown, "are not read", "", 0},
		{"neither asks", lib, []gnutlsreport.InContainers{file(not, base, top)}, no, "asks for no ML-KEM group", "", 0},
		{"one asks", lib, []gnutlsreport.InContainers{file(asks, top)}, no, "some of the images", "no yes", 0},
		{"the other asks", lib, []gnutlsreport.InContainers{file(asks, base), file(not, top)}, no, "some of the images", "yes no", 0},
		{"cannot be read", lib, []gnutlsreport.InContainers{unread}, unknown, "could not be read", "", 0},
		{"a mounted file asks", lib, []gnutlsreport.InContainers{mounted(asks)}, no, "(the file in " + web + " asks for it)", "", 0},
		{"a mounted file does not", lib, []gnutlsreport.InContainers{file(asks, base, top), mounted(not)}, yes, "asks for it", "", 1},
		{"a mounted file switches TLS 1.3 off", lib, []gnutlsreport.InContainers{file(asks, base, top), mounted(off)}, yes, "asks for it", "", 1},
		{"nor does the image's", lib, []gnutlsreport.InContainers{file(not, base, top), mounted(not)}, no, "asks for no ML-KEM group", "", 0},
	} {
		report := imageReport(test.folder)
		library := &report.Libraries[0]
		library.Name, library.UpstreamVersion, library.Path = "GnuTLS", "3.8.14", baseLayer+test.folder+"/libgnutls.so.30"
		library.LibraryEvidence = softwarereport.LibraryEvidence{LookedFor: []string{catalogue.MLKEM}} // its file was read
		report.ContainerGnuTLSConfigs = test.configs
		parts := (Finder{}).Stacks(report)
		if len(parts) != 1+test.parts {
			t.Fatalf("%s: %+v", test.name, parts)
		}
		images := []string{}
		for _, a := range parts[0].InImages {
			images = append(images, a.PostQuantum)
		}
		if parts[0].PostQuantum != test.answer || !strings.Contains(parts[0].Why, test.why) || strings.Join(images, " ") != test.images {
			t.Errorf("%s: %s, %s, images %q", test.name, parts[0].PostQuantum, parts[0].Why, images)
		}
		if test.parts > 0 && strings.HasSuffix(parts[1].Why, "do not set their own") != (test.configs[1].Settings[0] == not) {
			t.Errorf("%s: %s", test.name, parts[1].Why) // that setting holds for every program
		}
		if test.parts > 0 && (parts[1].Item != web || parts[1].PostQuantum != no) {
			t.Errorf("%s: %+v", test.name, parts[1])
		}
	}
}
