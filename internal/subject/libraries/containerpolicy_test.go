package libraries

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

const (
	baseLayer = "/var/lib/docker/overlay2/base/diff"
	topLayer  = "/var/lib/docker/overlay2/top/diff"
	stateFile = "/etc/crypto-policies/state/current"
	cnf       = "/etc/pki/tls/openssl.cnf"
)

// policyWith is a policy that allows these TLS groups.
func policyWith(name string, pq bool) *cryptopolicyreport.Policy {
	p := &cryptopolicyreport.Policy{Name: name, TLSGroups: []settingreport.Algorithm{{Name: "X25519", Primitives: []string{"X25519"}}}}
	if pq {
		p.TLSGroups = append(p.TLSGroups, settingreport.Algorithm{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}})
	}
	return p
}

// imageReport has OpenSSL 3.5 in the base layer, an image of that layer alone and
// one with a layer more.
func imageReport(folder string, policies ...cryptopolicyreport.InContainers) *hostreport.Report {
	return &hostreport.Report{
		Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: baseLayer + folder + "/libssl.so.3", FoundBy: "disk search",
			Capabilities: []string{catalogue.MLKEM}}},
		ReadinessFacts: &hostreport.ReadinessFacts{Images: []hostreport.ContainerImage{
			{Name: "Docker image base", Layers: []string{baseLayer}},
			{Name: "Docker image top", Layers: []string{baseLayer, topLayer}, Hidden: []string{baseLayer + stateFile}}}},
		ContainerCryptoPolicies: policies,
	}
}

// What the policies of the images that share a library say of it.
func TestImagePolicyAnswers(t *testing.T) {
	in := func(layer string, pq bool, configs ...string) cryptopolicyreport.InContainers {
		name := "DEFAULT"
		if pq {
			name = "DEFAULT:PQ"
		}
		return cryptopolicyreport.InContainers{Path: layer + stateFile, OpenSSLConfigs: configs, Policy: policyWith(name, pq)}
	}
	const config = baseLayer + cnf
	for _, test := range []struct {
		name        string
		folder      string
		policies    []cryptopolicyreport.InContainers
		library     string // the library's answer
		policyParts int    // the parts for policies that rule ML-KEM out
	}{
		{"no policy", "/usr/lib64", nil, hostreport.ReadyYes, 0},
		{"both rule it out", "/usr/lib64", []cryptopolicyreport.InContainers{in(baseLayer, false, config), in(topLayer, false, config)}, hostreport.ReadyNo, 0},
		{"both allow it", "/usr/lib64", []cryptopolicyreport.InContainers{in(baseLayer, true, config), in(topLayer, true, config)}, hostreport.ReadyYes, 0},
		{"they differ", "/usr/lib64", []cryptopolicyreport.InContainers{in(baseLayer, false, config), in(topLayer, true, config)}, hostreport.ReadyYes, 1},
		{"only one has a policy", "/usr/lib64", []cryptopolicyreport.InContainers{in(topLayer, false, config)}, hostreport.ReadyYes, 1},
		{"openssl.cnf does not include it", "/usr/lib64", []cryptopolicyreport.InContainers{in(baseLayer, false), in(topLayer, false)}, hostreport.ReadyYes, 0},
		{"a program's own copy", "/opt/app/lib", []cryptopolicyreport.InContainers{in(baseLayer, false, config), in(topLayer, false, config)}, hostreport.ReadyYes, 0},
	} {
		parts := (Finder{}).Stacks(imageReport(test.folder, test.policies...))
		if len(parts) != 1+test.policyParts {
			t.Errorf("%s: %d parts: %+v", test.name, len(parts), parts)
			continue
		}
		if differ := strings.HasSuffix(parts[0].Why, policiesDifferPhrase); differ != (test.policyParts > 0) {
			t.Errorf("%s: %s", test.name, parts[0].Why)
		}
		if parts[0].PostQuantum != test.library {
			t.Errorf("%s: the library is %q (%s), want %q", test.name, parts[0].PostQuantum, parts[0].Why, test.library)
		}
		for _, part := range parts[1:] {
			if part.PostQuantum != hostreport.ReadyNo || !strings.HasSuffix(part.Path, stateFile) || !strings.Contains(part.Why, "the crypto policy DEFAULT allows no post-quantum TLS group") {
				t.Errorf("%s: %+v", test.name, part)
			}
		}
	}
}

// A running container's policy is a part of its own if it rules ML-KEM out.
func TestRunningContainerPolicy(t *testing.T) {
	for _, pq := range []bool{true, false} {
		report := &hostreport.Report{ContainerCryptoPolicies: []cryptopolicyreport.InContainers{
			{Path: stateFile, Container: "Podman container web", Libraries: []string{"OpenSSL", "GnuTLS"}, Policy: policyWith("FIPS", pq)}}}
		parts := (Finder{}).Stacks(report)
		if pq && len(parts) != 0 || !pq && (len(parts) != 1 || parts[0].What != "Crypto policy FIPS in Podman container web" || parts[0].PostQuantum != hostreport.ReadyNo) {
			t.Errorf("post-quantum %v: %+v", pq, parts)
		}
	}
}

// GnuTLS offers ML-KEM only where a policy adds it, so it is ready for the images
// whose policy does, and the other policy is a part of its own.
func TestGnuTLSInImagesThatDiffer(t *testing.T) {
	without, with := policyWith("DEFAULT", false), policyWith("DEFAULT:PQ", true)
	for _, p := range []*cryptopolicyreport.Policy{without, with} {
		p.GnuTLSSet, p.GnuTLSGroups = true, p.TLSGroups
	}
	report := imageReport("/usr/lib64", cryptopolicyreport.InContainers{Path: baseLayer + stateFile, Policy: without},
		cryptopolicyreport.InContainers{Path: topLayer + stateFile, Policy: with})
	report.Libraries[0].Name, report.Libraries[0].UpstreamVersion = "GnuTLS", "3.8.10"
	report.Libraries[0].LibraryEvidence = softwarereport.LibraryEvidence{LookedFor: []string{catalogue.MLKEM}} // its file was read
	parts := (Finder{}).Stacks(report)
	if got := inImages(parts[0]); got != "no: the crypto policy DEFAULT allows GnuTLS no post-quantum TLS group | yes: supports ML-KEM"+policyAllowsPhrase {
		t.Errorf("in the images: %s", got)
	}
	if len(parts) != 2 || parts[0].PostQuantum != hostreport.ReadyYes || parts[1].PostQuantum != hostreport.ReadyNo || parts[1].Path != baseLayer+stateFile {
		t.Errorf("%+v", parts)
	}
}

// inImages are a part's answers in the images, in order.
func inImages(part subject.StackPart) string {
	list := []string{}
	for _, a := range part.InImages {
		list = append(list, a.PostQuantum+": "+a.Why)
	}
	return strings.Join(list, " | ")
}

// An image can keep the policy and have an openssl.cnf that does not include it:
// its OpenSSL is ready, and its GnuTLS is not.
func TestOpenSSLConfigWithoutThePolicy(t *testing.T) {
	policy := policyWith("DEFAULT", false)
	policy.GnuTLSSet, policy.GnuTLSGroups = true, policy.TLSGroups
	report := imageReport("/usr/lib64", cryptopolicyreport.InContainers{Path: baseLayer + stateFile, OpenSSLConfigs: []string{baseLayer + cnf}, Policy: policy})
	report.ReadinessFacts.Images[1].Hidden = []string{baseLayer + cnf} // the image on top has its own
	part := (Finder{}).Stacks(report)[0]
	if got := inImages(part); got != "no: the crypto policy DEFAULT allows no post-quantum TLS group | yes: supports ML-KEM" || part.PostQuantum != hostreport.ReadyYes {
		t.Errorf("OpenSSL is %s, and in the images %s", part.PostQuantum, got)
	}
	// The same where the file is there and the image has OpenSSL read another.
	report.ReadinessFacts.Images[1].Hidden = nil
	report.ContainerCryptoPolicies[0].NotFollowedIn = []containerpaths.Image{{Name: report.ReadinessFacts.Images[1].Name, Layers: report.ReadinessFacts.Images[1].Layers}}
	if got := inImages((Finder{}).Stacks(report)[0]); got != "no: the crypto policy DEFAULT allows no post-quantum TLS group | yes: supports ML-KEM" {
		t.Errorf("with another file named: %s", got)
	}
	report.Libraries[0].Name, report.Libraries[0].LookedFor = "GnuTLS", []string{catalogue.MLKEM}
	if part := (Finder{}).Stacks(report)[0]; part.PostQuantum != hostreport.ReadyNo || len(part.InImages) != 0 {
		t.Errorf("GnuTLS: %+v", part)
	}
}
