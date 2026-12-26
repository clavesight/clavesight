package truststore

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
)

// Images with the same list are one row, and a root is what each list says it is: one that
// an image added is the distribution's on this machine here.
func TestStoresInContainers(t *testing.T) {
	const added = "/usr/local/share/ca-certificates/x.crt"
	store := func(path, container string, extra bool) trustreport.InContainers {
		s := trustreport.InContainers{Path: path, Container: container, Roots: []string{"a", "b"}}
		if extra {
			s.Roots, s.AddedLocally = []string{"a", "b", "c"}, []trustreport.AddedRoot{{SHA256Fingerprint: "c", AddedFrom: added}}
		}
		return s
	}
	report := &hostreport.Report{
		TrustStores: []trustreport.Store{{Kind: trustreport.StoreSystem, Path: "/s", Roots: []trustreport.Root{{Subject: "CN=a", SHA256Fingerprint: "a", Source: trustreport.SourceAddedLocally, AddedFrom: "/here"}}}},
		ContainerTrustStores: []trustreport.InContainers{store("/one/list", "", false), store("/two/list", "", false), store("/three/list", "", true),
			store("/list", "Docker container web", true), store("/gone/list", "", true)},
		ContainerRoots: []trustreport.Root{{Subject: "CN=b", SHA256Fingerprint: "b", Source: trustreport.SourceDistribution}, {Subject: "CN=c", SHA256Fingerprint: "c", Source: trustreport.SourceAddedLocally}},
		ReadinessFacts: &hostreport.ReadinessFacts{Images: []hostreport.ContainerImage{
			{Name: "Docker image two:1", Layers: []string{"/two"}}, {Name: "Docker image one:1", Layers: []string{"/one"}},
			{Name: "Docker image three:1", Layers: []string{"/one", "/three"}, Hidden: []string{"/one/list"}}}}}
	stores := allStores(report)
	if len(stores) != 3 {
		t.Fatalf("got %+v", stores)
	}
	if s := stores[1]; s.Path != "Docker image one:1, Docker image two:1" || len(s.Roots) != 2 || s.Roots[0].Source != trustreport.SourceDistribution || s.Roots[0].AddedFrom != "" {
		t.Errorf("the plain list: %+v", s)
	}
	if s := stores[2]; s.Path != "Docker container web, Docker image three:1" || s.AddedLocally != 1 || s.Roots[2].Source != trustreport.SourceAddedLocally || s.Roots[2].AddedFrom != added {
		t.Errorf("the list with one more: %+v", s)
	}

	d := drawn{text: &strings.Builder{}}
	Subject{}.Draw(report, &judgement.Report{}, nil, d)
	for _, want := range []string{"\n/s|system|1|", "\n2||Docker image one:1, Docker image two:1\n", "\n3 (1 added locally)||Docker container web, ", added + "|Docker container web, Docker image three:1\n"} {
		if !strings.Contains(d.text.String(), want) {
			t.Errorf("no %q in:\n%s", want, d.text)
		}
	}
}

func TestCarriedBy(t *testing.T) {
	const layer = "/var/lib/docker/overlay2/x/diff"
	for file, want := range map[string]string{
		"/usr/lib/python3/site-packages/certifi/cacert.pem":             "Python's certifi package",
		"/usr/lib/python3/site-packages/pip/_vendor/certifi/cacert.pem": "pip's own list",
		"/usr/lib/python3/site-packages/grpc/_cython/roots.pem":         "gRPC's own list",
		"/usr/local/bin/node": "Node.js's own list",
		"/app/cacert.pem":     "/app/cacert.pem",
	} {
		if got := carriedBy(trustreport.InContainers{Path: layer + file, CarriedByProgram: true}); got != want {
			t.Errorf("%s: %q", file, got)
		}
	}
	if got := carriedBy(trustreport.InContainers{Path: layer + "/etc/ssl/cert.pem"}); got != "" {
		t.Errorf("the system's: %q", got)
	}
}
