//go:build !windows

package cryptopolicy

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/subject"
	policysubject "github.com/clavesight/clavesight/internal/subject/cryptopolicy"
)

const (
	classical = "TLS.MaxProtocol = TLSv1.3\nGroups = X25519:secp256r1\n"
	hybrid    = "TLS.MaxProtocol = TLSv1.3\nGroups = ?X25519MLKEM768:secp256r1\n"
	including = "[crypto_policy]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n"
)

func link(t *testing.T, root, path, target string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
}

func groupNames(p *cryptopolicyreport.Policy) string {
	list := []string{}
	for _, g := range p.TLSGroups {
		list = append(list, g.Name)
	}
	return strings.Join(list, ",")
}

// Each image's policy: the settings are links to /usr/share, followed inside the
// image and not on this machine; an image made from another may set a new policy;
// and one whose openssl.cnf does not include the policy says so.
func TestImagePolicies(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const settings = "/usr/share/crypto-policies/DEFAULT/opensslcnf.txt"
	root := t.TempDir()
	write(t, root, storage+"-layers/layers.json", `[{"id":"base"},{"id":"pq","parent":"base"},{"id":"plain","parent":"base"},{"id":"debian"}]`)
	write(t, root, storage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["pq:1"],"layer":"pq"},
		{"id":"3","names":["plain:1"],"layer":"plain"},{"id":"4","names":["debian:1"],"layer":"debian"}]`)
	base, pq, plain, debian := storage+"/base/diff", storage+"/pq/diff", storage+"/plain/diff", storage+"/debian/diff"
	write(t, root, base+cryptopolicyreport.StateFile, "DEFAULT\n")
	write(t, root, base+settings, classical)
	link(t, root, base+policyfiles.OpenSSLFile, settings)
	write(t, root, base+openSSLConfig, including)
	write(t, root, settings, "Groups = P-521\n") // this machine's, which must not be read
	write(t, root, pq+cryptopolicyreport.StateFile, "DEFAULT:PQ\n")
	write(t, root, pq+policyfiles.OpenSSLFile, hybrid)
	write(t, root, plain+openSSLConfig, "# no policy\n")
	write(t, root, debian+"/etc/ssl/openssl.cnf", "")

	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "OpenSSL", Path: base + "/usr/lib64/libssl.so.3"},
		{Name: "OpenSSL", Path: debian + "/usr/lib/libssl.so.3"},
		{Name: "OpenSSL", Path: "/usr/lib64/libssl.so.3"}}}
	collectImages(report, root)
	got := []string{}
	for _, p := range report.ContainerCryptoPolicies {
		got = append(got, p.Path+" "+p.Policy.Name+" "+groupNames(p.Policy)+" "+strings.Join(p.OpenSSLConfigs, ","))
	}
	slices.Sort(got)
	want := []string{
		base + cryptopolicyreport.StateFile + " DEFAULT x25519,secp256r1 (P-256) " + base + openSSLConfig,
		pq + cryptopolicyreport.StateFile + " DEFAULT:PQ X25519MLKEM768,secp256r1 (P-256) " + base + openSSLConfig,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if paths := (policysubject.Subject{}).Paths(report); len(paths) != 4 {
		t.Errorf("paths: %q", paths)
	}
	if len(report.Problems) > 0 {
		t.Errorf("problems: %q", report.Problems)
	}
}

// An image that names another file in OPENSSL_CONF follows the policy only if that file brings
// it in, whatever the image with the same layers does.
func TestImagePolicyByVariable(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	for value, follows := range map[string]bool{"": false, "/srv/none.cnf": false, "/srv/with.cnf": true, openSSLConfig: true} {
		root := t.TempDir()
		base := storage + "/base/diff"
		write(t, root, storage+"-layers/layers.json", `[{"id":"base"}]`)
		write(t, root, storage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["child:1"],"layer":"base"}]`)
		write(t, root, storage+"-images/2/="+base64.StdEncoding.EncodeToString([]byte("sha256:2")), `{"config":{"Env":["OPENSSL_CONF=`+value+`"]}}`)
		write(t, root, base+cryptopolicyreport.StateFile, "DEFAULT\n")
		write(t, root, base+policyfiles.OpenSSLFile, classical)
		write(t, root, base+openSSLConfig, including)
		write(t, root, base+"/srv/with.cnf", including)
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: base + "/usr/lib64/libssl.so.3"}}}
		collectImages(report, root)
		if len(report.ContainerCryptoPolicies) != 1 {
			t.Fatalf("%q: %+v", value, report.ContainerCryptoPolicies)
		}
		not := []string{}
		for _, image := range report.ContainerCryptoPolicies[0].NotFollowedIn {
			not = append(not, image.Name)
		}
		if want := map[bool]string{true: "", false: "Podman image child:1"}[follows]; strings.Join(not, ",") != want {
			t.Errorf("%q: not followed in %q, want %q", value, not, want)
		}
	}
}

// Without a library in an image there is nothing to read.
func TestNoImageLibraries(t *testing.T) {
	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: "/usr/lib64/libssl.so.3"}, {Name: "wolfSSL", Path: "/var/lib/docker/overlay2/a/diff/usr/lib/libwolfssl.so"}}}
	collectImages(report, t.TempDir())
	if len(report.ContainerCryptoPolicies) != 0 {
		t.Errorf("%+v", report.ContainerCryptoPolicies)
	}
}

// A running container's policy: left out when it is its image's, unless what it
// allows differs (Podman mounts other settings and leaves the file that names the
// policy), and only for programs that have a library that follows it.
func TestRunningPolicies(t *testing.T) {
	const layer = "/x/overlay2/abc/diff"
	for _, test := range []struct {
		name            string
		files           []string
		settings        string // what the container has now; its image has the classical ones
		config          string // /etc/crypto-policies/config
		openssl         string
		sameFile, fips  bool
		want, libraries string
	}{
		{"its image's", []string{"/lib64/libssl.so.3"}, classical, "DEFAULT", including, true, false, "", ""},
		{"changed there", []string{"/lib64/libssl.so.3"}, hybrid, "DEFAULT", including, false, false, "DEFAULT", "OpenSSL"},
		{"FIPS mounted over it", []string{"/lib64/libssl.so.3"}, "Groups = secp256r1\n", "# comment\nFIPS", including, true, true, "FIPS", "OpenSSL"},
		{"FIPS asked for, machine not in FIPS mode", []string{"/lib64/libssl.so.3"}, hybrid, "FIPS", including, true, false, "DEFAULT", "OpenSSL"},
		{"openssl.cnf without the policy", []string{"/lib64/libssl.so.3"}, hybrid, "DEFAULT", "", false, false, "", ""},
		{"GnuTLS needs no openssl.cnf", []string{"/lib64/libgnutls.so.30", "/lib64/libssl.so.3"}, hybrid, "DEFAULT", "", false, false, "DEFAULT", "GnuTLS"},
		{"no TLS", []string{"/lib64/libc.so.6"}, hybrid, "DEFAULT", including, false, false, "", ""},
	} {
		root := t.TempDir()
		write(t, root, cryptopolicyreport.StateFile, "DEFAULT\n")
		write(t, root, policyfiles.OpenSSLFile, test.settings)
		write(t, root, policyConfigFile, test.config+"\n")
		write(t, root, openSSLConfig, test.openssl)
		imageRoot := t.TempDir()
		write(t, imageRoot, cryptopolicyreport.StateFile, "DEFAULT\n")
		write(t, imageRoot, policyfiles.OpenSSLFile, classical)
		image, err := policyfiles.Read(imageRoot)
		if err != nil {
			t.Fatal(err)
		}
		report := &hostreport.Report{ContainerCryptoPolicies: []cryptopolicyreport.InContainers{{Path: layer + cryptopolicyreport.StateFile, Policy: describe(image)}}}
		if test.fips {
			report.FIPSMode = scalar.Yes
		}
		addRunning(report, subject.StartedContainer{Name: "Podman container web", Root: root,
			Result: processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/app", Files: test.files}}},
			Is:     func(string, string) bool { return test.sameFile }})
		name, libraries := "", ""
		if added := report.ContainerCryptoPolicies[1:]; len(added) == 1 {
			name, libraries = added[0].Policy.Name, strings.Join(added[0].Libraries, ",")
			if added[0].Container != "Podman container web" || added[0].Path != cryptopolicyreport.StateFile {
				t.Errorf("%s: %+v", test.name, added[0])
			}
		}
		if name != test.want || libraries != test.libraries {
			t.Errorf("%s: policy %q for %q, want %q for %q", test.name, name, libraries, test.want, test.libraries)
		}
	}
}

// A container that set a policy itself has it read, running or not. One that did not
// is left out, and so is one whose policy is followed by nothing it has.
func TestContainerThatSetsAPolicy(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	root := t.TempDir()
	write(t, root, storage+"-layers/layers.json", `[{"id":"base"},{"id":"set","parent":"base"},{"id":"left","parent":"base"},{"id":"gone","parent":"base"}]`)
	write(t, root, storage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"}]`)
	write(t, root, storage+"-containers/containers.json", `[{"id":"a","names":["set"],"layer":"set"},{"id":"b","names":["left"],"layer":"left"},{"id":"c","names":["gone"],"layer":"gone"}]`)
	base, set, gone := storage+"/base/diff", storage+"/set/diff", storage+"/gone/diff"
	const library = "/usr/lib64/libssl.so.3"
	write(t, root, base+library, "")
	write(t, root, base+cryptopolicyreport.StateFile, "DEFAULT\n")
	write(t, root, base+policyfiles.OpenSSLFile, hybrid)
	write(t, root, base+openSSLConfig, including)
	write(t, root, storage+"/left/diff/etc/motd", "")
	for _, layer := range []string{set, gone} {
		write(t, root, layer+cryptopolicyreport.StateFile, "DEFAULT:NOPQ\n")
		write(t, root, layer+policyfiles.OpenSSLFile, classical)
	}
	write(t, root, gone+"/usr/lib64/.wh.libssl.so.3", "")

	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: base + library}}}
	collectImages(report, root)
	if len(report.ContainerCryptoPolicies) != 2 {
		t.Fatalf("got %+v", report.ContainerCryptoPolicies)
	}
	i := slices.IndexFunc(report.ContainerCryptoPolicies, func(p cryptopolicyreport.InContainers) bool { return p.Container != "" })
	if i < 0 {
		t.Fatal("no container's")
	}
	p := &report.ContainerCryptoPolicies[i]
	if p.Container != "Podman container set" || p.Path != set+cryptopolicyreport.StateFile || p.Policy.Name != "DEFAULT:NOPQ" || !slices.Equal(p.Libraries, []string{"OpenSSL"}) || strings.Contains(groupNames(p.Policy), "MLKEM") {
		t.Errorf("%+v", p)
	}
	if paths := (policysubject.Subject{}).Paths(report); !slices.Contains(paths, p.Path) {
		t.Errorf("not among the paths: %q", paths)
	}

	// It runs, with something else mounted there.
	mounted := t.TempDir()
	write(t, mounted, cryptopolicyreport.StateFile, "DEFAULT\n")
	write(t, mounted, policyfiles.OpenSSLFile, hybrid)
	write(t, mounted, openSSLConfig, including)
	addRunning(report, subject.StartedContainer{Name: "Podman container set", Root: mounted, Layer: set,
		Result: processreport.Result{Processes: []processreport.Process{{Files: []string{library}}}}, Is: func(string, string) bool { return false }})
	if len(report.ContainerCryptoPolicies) != 2 || !strings.Contains(groupNames(p.Policy), "MLKEM") {
		t.Errorf("as it runs: %+v", report.ContainerCryptoPolicies)
	}
}
