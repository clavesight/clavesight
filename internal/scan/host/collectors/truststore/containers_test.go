package truststore

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/subject"
)

// The list of each image, and of the containers that have one of their own: added to in the
// container, or with a file of the machine mounted over it.
func TestStoresInImages(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const debian, redHat = "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
	root := t.TempDir()
	layer := func(name string) string { return storage + "/" + name + "/diff" }
	public, private, mine := newRoot(t, "Public CA"), newRoot(t, "Private CA"), newRoot(t, "Machine CA")
	print := func(der []byte) string {
		certificate, err := certread.ParseOne(der)
		if err != nil {
			t.Fatal(err)
		}
		return certread.Fingerprint(certificate)
	}
	put(t, root, storage+"-layers/layers.json", `[{"id":"base"},{"id":"more","parent":"base"},{"id":"red"},{"id":"own","parent":"base"},{"id":"same","parent":"base"},{"id":"mounted","parent":"base"}]`)
	put(t, root, storage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["more:1"],"layer":"more"},{"id":"3","names":["red:1"],"layer":"red"}]`)
	put(t, root, storage+"-containers/containers.json", `[{"id":"9","names":["own"],"layer":"own"},{"id":"8","names":["same"],"layer":"same"},{"id":"7","names":["mounted"],"layer":"mounted"}]`)
	put(t, root, storage+"-containers/7/userdata/config.json", `{"mounts":[{"type":"bind","source":"/srv/list.pem","destination":"`+debian+`"}]}`)
	put(t, root, "/srv/list.pem", asPEM("CERTIFICATE", mine))
	put(t, root, debian, asPEM("CERTIFICATE", mine)) // this machine's, which must not be read
	put(t, root, layer("base")+debian, asPEM("CERTIFICATE", public))
	put(t, root, layer("more")+"/usr/local/share/ca-certificates/ours/private.crt", asPEM("CERTIFICATE", private))
	put(t, root, layer("more")+debian, asPEM("CERTIFICATE", public, private))
	put(t, root, layer("red")+redHat, asPEM("CERTIFICATE", public))
	put(t, root, layer("own")+debian, asPEM("CERTIFICATE", public, private))
	put(t, root, layer("same")+"/usr/local/share/ca-certificates/private.crt", asPEM("CERTIFICATE", private)) // not taken in

	report := &hostreport.Report{ScanStarted: time.Now(), TrustStores: []trustreport.Store{{Roots: []trustreport.Root{{SHA256Fingerprint: print(public)}}}}}
	reader := newContainerReader(report)
	reader.images(root)
	reader.markChanged()
	got := []string{}
	for _, s := range report.ContainerTrustStores {
		line := s.Container + s.Path + ":"
		for _, fingerprint := range s.Roots {
			line += map[string]string{print(public): " public", print(private): " private", print(mine): " machine"}[fingerprint]
		}
		for _, a := range s.AddedLocally {
			line += " from " + a.AddedFrom
		}
		got = append(got, line)
	}
	slices.Sort(got)
	want := []string{
		"Podman container mounted" + debian + ": machine from " + debian,
		layer("base") + debian + ": public",
		layer("more") + debian + ": public private from /usr/local/share/ca-certificates/ours/private.crt",
		layer("own") + debian + ": public private from " + debian,
		layer("red") + redHat + ": public"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Each root that the machine's own stores do not describe is described once, the one
	// those that were added in full.
	if len(report.ContainerRoots) != 2 {
		t.Fatalf("roots: %+v", report.ContainerRoots)
	}
	for _, r := range report.ContainerRoots {
		if r.Details == nil || r.Source != trustreport.SourceAddedLocally {
			t.Errorf("%s: %s, details %v", r.Subject, r.Source, r.Details != nil)
		}
	}
}

// A running container is added only if its list is not one of the images'.
func TestRunningStores(t *testing.T) {
	const name = "/etc/ssl/certs/ca-certificates.crt"
	root := t.TempDir()
	put(t, root, name, asPEM("CERTIFICATE", newRoot(t, "A CA")))
	for what, c := range map[string]struct {
		known []trustreport.InContainers
		same  bool
		want  int
	}{
		"its image's":       {[]trustreport.InContainers{{Path: "/layer" + name}}, true, 1},
		"another":           {[]trustreport.InContainers{{Path: "/layer" + name}}, false, 2},
		"its own":           {[]trustreport.InContainers{{Path: "/var/lib/docker/overlay2/own/diff" + name}}, false, 1},
		"read when stopped": {[]trustreport.InContainers{{Path: name, Container: "container web"}}, false, 1},
	} {
		report := &hostreport.Report{ScanStarted: time.Now(), ContainerTrustStores: c.known}
		newContainerReader(report).running(subject.StartedContainer{Name: "container web", Root: root, Layer: "/var/lib/docker/overlay2/own/diff", Result: processreport.Result{},
			Is: func(string, string) bool { return c.same }})
		last := report.ContainerTrustStores[len(report.ContainerTrustStores)-1]
		if len(report.ContainerTrustStores) != c.want || c.same == (len(last.Roots) == 1) {
			t.Errorf("%s: %+v", what, report.ContainerTrustStores)
		}
	}
}

// What is no list is passed over, and one that cannot be read is a problem.
func TestNoListInContainer(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/etc/ssl/cert.pem", "no certificate")
	if err := os.MkdirAll(filepath.Join(root, "/etc/ssl/certs/ca-certificates.crt"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := &hostreport.Report{ScanStarted: time.Now()}
	newContainerReader(report).running(subject.StartedContainer{Name: "container web", Root: root, Is: func(string, string) bool { return false }})
	if len(report.ContainerTrustStores) != 0 || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "container web") {
		t.Errorf("%+v %q", report.ContainerTrustStores, report.Problems)
	}
}

// The lists that programs in images carry are read, and are never taken for the system's.
func TestCarriedLists(t *testing.T) {
	const layer = "/srv/pods/overlay/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/diff"
	const certifi, node = layer + "/usr/lib/python3/site-packages/certifi/cacert.pem", layer + "/usr/local/bin/node"
	root := t.TempDir()
	list := asPEM("CERTIFICATE", newRoot(t, "One"), newRoot(t, "Two"), newRoot(t, "Three"))
	put(t, root, certifi, list)
	put(t, root, layer+"/app/cert.pem", asPEM("CERTIFICATE", newRoot(t, "Alone"))) // a certificate, no list
	put(t, root, node, "\x7fELF\x00"+list+"\x00")
	report := &hostreport.Report{ScanStarted: time.Now()}
	newContainerReader(report).carried(root, []string{certifi, layer + "/app/cert.pem", layer + "/gone/cacert.pem"}, []string{node})
	if len(report.ContainerTrustStores) != 2 || len(report.ContainerRoots) != 3 || len(report.Problems) != 1 {
		t.Fatalf("%+v, %d roots, %q", report.ContainerTrustStores, len(report.ContainerRoots), report.Problems)
	}
	for i, path := range []string{certifi, node} {
		if s := report.ContainerTrustStores[i]; s.Path != path || !s.CarriedByProgram || len(s.Roots) != 3 {
			t.Errorf("%+v", s)
		}
	}
	// A container with a system's store beside them.
	put(t, root, "/etc/ssl/cert.pem", asPEM("CERTIFICATE", newRoot(t, "System")))
	newContainerReader(report).running(subject.StartedContainer{Name: "container web", Root: root, Layer: layer, Is: func(string, string) bool { return true }})
	if len(report.ContainerTrustStores) != 3 || report.ContainerTrustStores[2].CarriedByProgram || len(report.ContainerRoots) != 4 {
		t.Errorf("with the system's: %+v, %d roots", report.ContainerTrustStores, len(report.ContainerRoots))
	}
}

func TestSystemsOwnFiles(t *testing.T) {
	for file, want := range map[string]bool{
		"/etc/ssl/certs/ca-certificates.crt": true, "/etc/pki/tls/certs/ca-bundle.crt": true,
		"/usr/lib/python3/site-packages/certifi/cacert.pem": false, "/app/roots.pem": false,
	} {
		if isSystems(file) != want {
			t.Errorf("%s: want %v", file, want)
		}
	}
}
