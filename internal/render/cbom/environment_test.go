package cbom

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// machineRecord is a host scan of a machine with this name.
func machineRecord(name string, report hostreport.Report) results.Record {
	report.Mode = "host"
	report.Machine.HostName, report.Machine.OS = name, "linux"
	return results.Record{Kind: results.KindHost, MachineID: name, Host: &report}
}

// environmentParts gives an environment CBOM's components by reference, and what
// each depends on and provides. It fails the test if a reference is there twice
// or leads nowhere.
func environmentParts(t *testing.T, bom *BOM) (components map[string]Component, dependsOn, provides map[string][]string) {
	t.Helper()
	components, dependsOn, provides = map[string]Component{}, map[string][]string{}, map[string][]string{}
	for _, c := range bom.Components {
		if _, twice := components[c.BOMRef]; twice {
			t.Errorf("%s is there twice", c.BOMRef)
		}
		components[c.BOMRef] = c
	}
	for _, d := range bom.Dependencies {
		dependsOn[d.Ref], provides[d.Ref] = d.DependsOn, d.Provides
		for _, ref := range append(append([]string{d.Ref}, d.DependsOn...), d.Provides...) {
			if _, found := components[ref]; !found {
				t.Errorf("a dependency names %s, which is not there", ref)
			}
		}
	}
	return components, dependsOn, provides
}

// TestMachinesWithTheSamePath: a file at the same path on two machines is two
// files. Each machine's own must be in the CBOM, linked to that machine, and the
// machine's properties must name it.
func TestMachinesWithTheSamePath(t *testing.T) {
	machine := func(name, algorithm string, target string) results.Record {
		return machineRecord(name, hostreport.Report{
			KeyFiles:       []certreport.KeyFile{{Path: "/etc/ssl/key.pem", Owner: "nginx", Format: "PEM", Algorithm: algorithm}},
			DotNetPrograms: []dotnetreport.Program{{Path: `C:\app\app.exe`, Target: target}},
		})
	}
	components, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), nil, nil,
		[]results.Record{machine("web1", "Ed25519", "4.8"), machine("web2", "ML-DSA-65", "4.5")}, nil, "r.jsonl"))
	for host, want := range map[string]struct{ algorithm, target string }{"web1": {"Ed25519", "4.8"}, "web2": {"ML-DSA-65", "4.5"}} {
		ref := "host:machine=" + host
		algorithm, target := "", ""
		for _, to := range dependsOn[ref] {
			c := components[to]
			if strings.HasPrefix(to, "private-key:") {
				algorithm = strings.TrimPrefix(c.CryptoProperties.RelatedCryptoMaterialProperties.RelatedCryptographicAssets[0].Ref, "algorithm:")
				if text := property(components[ref], "clavesight:key-file"); !strings.HasPrefix(text, to+" in /etc/ssl/key.pem ") {
					t.Errorf("%s: the key is %s, but the machine says %q", host, to, text)
				}
			}
			if strings.HasPrefix(to, "dotnet:") {
				target = strings.TrimPrefix(property(c, "clavesight:built-for"), ".NET Framework ")
			}
		}
		if algorithm != want.algorithm || target != want.target {
			t.Errorf("%s: key %q, program for %q; want %+v", host, algorithm, target, want)
		}
	}
}

// TestSharedUnlessDifferent: a library that is the same on two machines is one
// component, which says what needs it on each. One of the same path and version
// that can do something else (built without ML-KEM) is another.
func TestSharedUnlessDifferent(t *testing.T) {
	const path = "/usr/lib/libssl.so.3"
	machine := func(name string, linkedBy string, capabilities ...string) results.Record {
		return machineRecord(name, hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: path, UpstreamVersion: "3.5.1",
			FoundBy: "package", LinkedBy: []string{linkedBy}, Capabilities: capabilities}}})
	}
	components, dependsOn, provides := environmentParts(t, BuildEnvironment(list.All(), nil, nil, []results.Record{
		machine("a", "/usr/bin/curl", "TLS 1.3", "ML-KEM"), machine("b", "/usr/bin/wget", "TLS 1.3", "ML-KEM"), machine("c", "/usr/bin/curl", "TLS 1.3"),
	}, nil, "r.jsonl"))

	libraryOf := func(host string) string {
		for _, to := range dependsOn["host:machine="+host] {
			if strings.HasPrefix(to, "library:") {
				return to
			}
		}
		t.Fatalf("%s has no library: %v", host, dependsOn)
		return ""
	}
	a, b, c := libraryOf("a"), libraryOf("b"), libraryOf("c")
	if a != b || a == c || a != "library:"+path+"@3.5.1" {
		t.Errorf("libraries %s, %s and %s; want the first two the same", a, b, c)
	}
	if len(provides[a]) == 0 || len(provides[c]) != 0 {
		t.Errorf("provided: %v by the one with ML-KEM, %v by the one without", provides[a], provides[c])
	}
	linked := []string{}
	for _, p := range components[a].Properties {
		if p.Name == "clavesight:linked-by" {
			linked = append(linked, p.Value)
		}
	}
	if want := []string{"a: 1 programs or modules: /usr/bin/curl", "b: 1 programs or modules: /usr/bin/wget"}; !slices.Equal(linked, want) {
		t.Errorf("linked by %q, want %q", linked, want)
	}
}

// TestSigningKeysAreLinked: a key a machine trusts to sign its software is
// something that machine depends on, and one key on two machines is one key.
func TestSigningKeysAreLinked(t *testing.T) {
	machine := func(name string) results.Record {
		return machineRecord(name, hostreport.Report{SigningKeys: []signingreport.Key{{Manager: "apt", Name: "Debian", Fingerprint: "AB12",
			Algorithm: "RSA", Bits: 4096, TrustedBy: []signingreport.KeySource{{File: "/etc/apt/" + name + ".gpg"}}}}})
	}
	_, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), nil, nil, []results.Record{machine("a"), machine("b")}, nil, "r.jsonl"))
	for _, host := range []string{"a", "b"} {
		if !slices.Contains(dependsOn["host:machine="+host], "signing-key:apt:AB12") {
			t.Errorf("%s depends on %v", host, dependsOn["host:machine="+host])
		}
	}
}

// TestCertificateSeenTwice: what one scan could not say about a certificate is
// filled in from another: its details, and who issued it.
func TestCertificateSeenTwice(t *testing.T) {
	record := func(name string, certificate tlsreport.CertificateReport) results.Record {
		report := baseReport()
		report.Target.Host, report.Target.Port = name, 443
		report.TLS = &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			Certificates: []tlsreport.CertificateReport{certificate}}
		return results.Record{Kind: results.KindServer, SavedAt: time.Now(), Server: report}
	}
	leaf := tlsreport.CertificateReport{Subject: "CN=web", Issuer: "CN=CA", SHA256Fingerprint: strings.Repeat("a", 64)}
	full := leaf
	full.SerialNumber = "1234"
	full.Details = certinfo.CertificateDetails{TBSSHA256: strings.Repeat("c", 64), DER: "MII="}
	full.IssuerFingerprint, full.IssuerMatch = strings.Repeat("b", 64), "signature"
	full.Chain = []tlsreport.ChainCertReport{{Subject: "CN=CA", Issuer: "CN=CA", SHA256Fingerprint: full.IssuerFingerprint}}

	for name, servers := range map[string][]results.Record{
		"the full one last":  {record("a.example", leaf), record("b.example", full)},
		"the full one first": {record("a.example", full), record("b.example", leaf)},
	} {
		components, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), servers, nil, nil, nil, "r.jsonl"))
		ref := "certificate:" + leaf.SHA256Fingerprint
		got := components[ref]
		p := got.CryptoProperties.CertificateProperties
		if p.Fingerprint == nil || p.SerialNumber != "1234" || property(got, "clavesight:certificate-der-base64") != "MII=" {
			t.Errorf("%s: the details are missing: %+v %v", name, p, got.Properties)
		}
		if want := "certificate:" + full.IssuerFingerprint; property(got, "clavesight:issued-by") != want+" (signature)" || !slices.Contains(dependsOn[ref], want) {
			t.Errorf("%s: the issuer is missing: %v %v", name, got.Properties, dependsOn[ref])
		}
		if len(got.Properties) != 2 {
			t.Errorf("%s: properties %v", name, got.Properties)
		}
	}
}

// TestEveryKnownSuiteHasACipher: no suite in the scanner's tables is left
// without its cipher, or with more than one hash.
func TestEveryKnownSuiteHasACipher(t *testing.T) {
	b := newBuilder(list.All(), time.Now(), &Component{})
	for _, suites := range [][]tlsreport.CipherSuiteInfo{tlsreport.LegacyCipherSuites, tlsreport.PSKCipherSuites, tlsreport.TLS13CipherSuites} {
		for _, s := range suites {
			_, _, primitives, found := tlsreport.CipherSuiteByName(s.Name)
			refs := b.addSuiteAlgorithms(s.Name, "", primitives)
			ciphers, hashes := 0, 0
			for _, ref := range refs {
				switch {
				case strings.HasPrefix(ref, "algorithm:tls-cipher:"):
					ciphers++
				case strings.HasPrefix(ref, "algorithm:tls-mac:"), strings.HasPrefix(ref, "algorithm:tls-kdf:"):
					hashes++
				}
			}
			if !found || ciphers != 1 || hashes > 1 {
				t.Errorf("%s (%v): %v", s.Name, primitives, refs)
			}
		}
	}
}

// TestWhereAServerWasSeen: a server's entry says where and when it was scanned,
// and keeps what the scan said of it; what is not known is left out.
func TestWhereAServerWasSeen(t *testing.T) {
	report := func() results.Record {
		server := baseReport()
		server.TLS = &tlsreport.Report{Notes: []string{"a note"}}
		return results.Record{Kind: results.KindServer, Server: server, SavedAt: time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)}
	}
	plain, full := report(), report()
	full.ScannedFrom, full.MachineID, full.MachineIDSource, full.Site = "laptop", "77", "system", "london"
	for _, c := range []struct {
		record results.Record
		want   []Property
	}{
		{plain, []Property{{"clavesight:note", "a note"}, {"clavesight:saved-at", "2026-12-23T09:00:00Z"}}},
		{full, []Property{{"clavesight:note", "a note"}, {"clavesight:saved-at", "2026-12-23T09:00:00Z"}, {"clavesight:scanned-from", "laptop"},
			{"clavesight:machine-id", "77 (from system)"}, {"clavesight:site", "london"}}},
	} {
		components, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), []results.Record{c.record}, nil, nil, nil, "r.jsonl"))
		ref := "server:" + results.ServerKey(c.record)
		properties := components[ref].Properties
		if len(properties) < len(c.want) || !slices.Equal(properties[len(properties)-len(c.want):], c.want) {
			t.Errorf("properties %v, want them to end with %v", properties, c.want)
		}
		if _, found := dependsOn[ref]; found {
			t.Error("a server with nothing found has an entry in the dependencies")
		}
	}
}

// TestHostSaysItsMachineIDOnce: a host's own scan has it already.
func TestHostSaysItsMachineIDOnce(t *testing.T) {
	record := machineRecord("web1", hostreport.Report{})
	record.Host.Machine.MachineID, record.Host.Machine.MachineIDSource, record.MachineIDSource = "web1", "system", "system"
	components, _, _ := environmentParts(t, BuildEnvironment(list.All(), nil, nil, []results.Record{record}, nil, "r.jsonl"))
	ids := []string{}
	for _, p := range components["host:machine=web1"].Properties {
		if p.Name == "clavesight:machine-id" {
			ids = append(ids, p.Value)
		}
	}
	if !slices.Equal(ids, []string{"web1 (from system)"}) {
		t.Errorf("machine IDs %q", ids)
	}
}

// TestRenameFirst: a path can hold spaces, and start like another.
func TestRenameFirst(t *testing.T) {
	own := map[string]string{"k:/a": "k:m:/a", "k:/a b": "k:m:/a b"}
	for value, want := range map[string]string{
		"k:/a in /a":    "k:m:/a in /a",
		"k:/a b in /a":  "k:m:/a b in /a",
		"k:/a: apt key": "k:m:/a: apt key",
		"k:/a":          "k:m:/a",
		"k:/abc in x":   "k:/abc in x", // another path
		"see k:/a":      "see k:/a",
		"":              "",
	} {
		for range 5 { // a map's order changes
			if got := renameFirst(value, own); got != want {
				t.Fatalf("renameFirst(%q) = %q, want %q", value, got, want)
			}
		}
	}
}

// TestKeyIDMatch: two certificates with different key identifiers are not a
// pair, and a missing one says nothing.
func TestKeyIDMatch(t *testing.T) {
	for _, c := range []struct {
		authority, subject, how string
		ok                      bool
	}{
		{"aa", "aa", "issuer name and key identifier (signature not checked)", true},
		{"aa", "bb", "", false},
		{"", "bb", "issuer name only (signature not checked)", true},
		{"aa", "", "issuer name only (signature not checked)", true},
	} {
		if how, ok := keyIDMatch(c.authority, c.subject); how != c.how || ok != c.ok {
			t.Errorf("%q and %q: %q %v", c.authority, c.subject, how, ok)
		}
	}
}

// TestRootsOfWholeChains: a root is looked for by every certificate of a chain,
// also those of the HTTP/3 service and of a redirect's server. One that signed
// itself, or whose issuer the scan found, is left as it is.
func TestRootsOfWholeChains(t *testing.T) {
	print := func(c string) string { return strings.Repeat(c, 64) }
	root := trustreport.Root{Subject: "CN=Root", SHA256Fingerprint: print("0"), Source: trustreport.SourceDistribution}
	server := func(certificate tlsreport.CertificateReport) *netreport.Server {
		report := baseReport()
		report.TLS = &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}, Certificates: []tlsreport.CertificateReport{certificate}}
		report.HTTPS = &httpreport.Report{}
		return report
	}
	outer := server(tlsreport.CertificateReport{Subject: "CN=web", Issuer: "CN=Sub", SHA256Fingerprint: print("1"), IssuerFingerprint: print("2"), IssuerMatch: "signature",
		Chain: []tlsreport.ChainCertReport{{Subject: "CN=Sub", Issuer: "CN=Root", SHA256Fingerprint: print("2")}}})
	outer.QUICScan = server(tlsreport.CertificateReport{Subject: "CN=quic", Issuer: "CN=Root", SHA256Fingerprint: print("3")})
	outer.RedirectScan = server(tlsreport.CertificateReport{Subject: "CN=Root", Issuer: "CN=Root", SHA256Fingerprint: print("4")}) // another of that name
	known := server(tlsreport.CertificateReport{Subject: "CN=known", Issuer: "CN=Root", SHA256Fingerprint: print("5"), IssuerFingerprint: print("6"), IssuerMatch: "signature",
		Chain: []tlsreport.ChainCertReport{{Subject: "CN=Root", Issuer: "CN=Root", SHA256Fingerprint: print("6")}}})
	known.Target.Host = "known.test"

	_, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), []results.Record{{Kind: results.KindServer, Server: outer}, {Kind: results.KindServer, Server: known}}, nil,
		[]results.Record{machineRecord("web1", hostreport.Report{TrustStores: []trustreport.Store{{Kind: "system", Roots: []trustreport.Root{root}}}})}, nil, "r.jsonl"))
	for from, want := range map[string][]string{"1": {"2"}, "2": {"0"}, "3": {"0"}, "4": nil, "5": {"6"}, "6": nil} {
		refs := []string{}
		for _, to := range want {
			refs = append(refs, "certificate:"+print(to))
		}
		if got := dependsOn["certificate:"+print(from)]; !slices.Equal(got, refs) {
			t.Errorf("certificate %s depends on %v, want %v", from, got, want)
		}
	}
}

// TestWhatEachDependsOn: a server is linked to its protocols, through which its
// certificates are found, and a machine to its roots; neither to algorithms.
// What a scan says of how it got a certificate is not said of the other's.
func TestWhatEachDependsOn(t *testing.T) {
	root := strings.Repeat("a", 64)
	server := func(host string, fromStore bool) results.Record {
		report := baseReport()
		report.Target.Host = host
		report.TLS = &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
			Certificates: []tlsreport.CertificateReport{{Subject: "CN=" + host, Issuer: "CN=R", SHA256Fingerprint: strings.Repeat(host[:1], 64), IssuerFingerprint: root, IssuerMatch: "signature",
				Chain: []tlsreport.ChainCertReport{{Subject: "CN=R", Issuer: "CN=R", SHA256Fingerprint: root, FromTrustStore: fromStore}}}}}
		return results.Record{Kind: results.KindServer, Server: report}
	}
	host := machineRecord("web1", hostreport.Report{TrustStores: []trustreport.Store{{Kind: "system",
		Roots: []trustreport.Root{{Subject: "CN=R", SHA256Fingerprint: root, Source: trustreport.SourceDistribution}}}}})
	components, dependsOn, _ := environmentParts(t, BuildEnvironment(list.All(), []results.Record{server("1.test", false), server("2.test", true)}, nil, []results.Record{host}, nil, "r.jsonl"))
	for ref, want := range map[string]string{"server:1.test:443": "protocol:1.test:443:TLS 1.3", "server:2.test:443": "protocol:2.test:443:TLS 1.3", "host:machine=web1": "certificate:" + root} {
		if got := dependsOn[ref]; !slices.Equal(got, []string{want}) {
			t.Errorf("%s depends on %v, want only %s", ref, got, want)
		}
	}
	if got := components["certificate:"+root].Properties; hasProperty(got, certificateSource) {
		t.Errorf("a root the first server did send is said not to be: %v", got)
	}
}
