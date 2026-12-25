package cbom

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// propertiesOf are all the values of a component's property.
func propertiesOf(c Component, name string) []string {
	values := []string{}
	for _, p := range c.Properties {
		if p.Name == name {
			values = append(values, p.Value)
		}
	}
	return values
}

// The policies of images and containers are in the CBOM, on a machine that has none of its
// own (Debian running Red Hat's images). Images with the same policy share its components, and
// an image whose OpenSSL does not follow the policy is in the machine's properties only.
func TestContainerPolicies(t *testing.T) {
	const state, cnf = cryptopolicyreport.StateFile, "/etc/pki/tls/openssl.cnf"
	policy := func(name, group string) *cryptopolicyreport.Policy {
		return &cryptopolicyreport.Policy{Name: name,
			TLSVersions: []settingreport.Algorithm{{Name: "TLS 1.2"}, {Name: "TLS 1.3"}},
			TLSGroups:   []settingreport.Algorithm{{Name: group, Primitives: []string{group}}}, Files: []string{"/policy"}}
	}
	inImage := func(layer string, p *cryptopolicyreport.Policy) cryptopolicyreport.InContainers {
		return cryptopolicyreport.InContainers{Path: layer + state, OpenSSLConfigs: []string{layer + cnf}, Policy: p}
	}
	report := hostreport.Report{
		ReadinessFacts: &hostreport.ReadinessFacts{Images: []hostreport.ContainerImage{
			{Name: "image one", Layers: []string{"/l/a"}},
			{Name: "image two", Layers: []string{"/l/b"}},
			{Name: "image other-conf", Layers: []string{"/l/a"}, Hidden: []string{"/l/a" + cnf}},
			{Name: "image pq", Layers: []string{"/l/a", "/l/c"}, Hidden: []string{"/l/a" + state, "/l/a" + cnf}},
			{Name: "container files", Layers: []string{"/l/a", "/l/d"}, Container: true},
		}},
		ContainerCryptoPolicies: []cryptopolicyreport.InContainers{
			inImage("/l/a", policy("DEFAULT", "x25519")), inImage("/l/b", policy("DEFAULT", "x25519")),
			inImage("/l/c", policy("DEFAULT:PQ", "X25519MLKEM768")),
			inImage("/l/gone", policy("LEGACY", "x25519")), // no image uses it
			{Path: state, Container: "container web", Libraries: []string{"OpenSSL"}, Policy: policy("FIPS", "secp256r1 (P-256)")},
			{Path: state, Container: "container tls-by-gnutls", Libraries: []string{"GnuTLS"}, Policy: policy("FUTURE", "secp256r1 (P-256)")},
			{Path: state, Container: "container unread"}, // its policy could not be read
		},
	}
	env := BuildEnvironment(list.All(), nil, nil, []results.Record{machineRecord("m1", report), machineRecord("m2", report)}, nil, "r.jsonl")
	components, dependsOn, _ := environmentParts(t, env)

	host := components["host:machine=m1"]
	want := []string{
		"DEFAULT in image one (/l/a" + state + ")",
		"DEFAULT in image other-conf (/l/a" + state + "); not followed by an OpenSSL there",
		"DEFAULT in image two (/l/b" + state + ")",
		"DEFAULT:PQ in image pq (/l/c" + state + ")",
		"FIPS in container web (" + state + ")",
		"FUTURE in container tls-by-gnutls (" + state + "); not followed by an OpenSSL there",
	}
	if got := propertiesOf(host, "clavesight:container-crypto-policy"); !slices.Equal(got, want) {
		t.Errorf("the machine's properties:\n%s", strings.Join(got, "\n"))
	}
	if property(host, "clavesight:crypto-policy") != "" {
		t.Error("the machine has no policy of its own")
	}
	names := []string{}
	for _, ref := range dependsOn["host:machine=m1"] {
		c := components[ref]
		groups := []string{}
		for _, asset := range c.CryptoProperties.ProtocolProperties.RelatedCryptographicAssets {
			groups = append(groups, components[asset.Ref].Name)
		}
		names = append(names, c.Name+" | "+strings.Join(propertiesOf(c, "clavesight:crypto-policy-in"), ", ")+" | "+strings.Join(groups, ", "))
	}
	slices.Sort(names)
	if len(names) != 6 { // three policies, two TLS versions each
		t.Errorf("%d components", len(names))
	}
	for _, want := range []string{
		"TLS 1.3 (allowed by crypto policy DEFAULT in image one, image two) (m1) | image one, image two | x25519",
		"TLS 1.3 (allowed by crypto policy DEFAULT:PQ in image pq) (m1) | image pq | X25519MLKEM768",
		"TLS 1.3 (allowed by crypto policy FIPS in container web) (m1) | container web | secp256r1 (P-256)",
	} {
		if !slices.Contains(names, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(names, "\n"))
		}
	}
}
