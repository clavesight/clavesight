package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// These tests are about a policy file that does not trust some post-quantum
// algorithms: every place that gives an answer must follow it, and say why.
// The samples here are ready without such a file, so that a subject which
// forgets to ask judgement.Trust is caught still saying so.

// policyWithout is the built-in policy without trust in the names given.
func policyWithout(t *testing.T, names ...string) *policy.Policy {
	t.Helper()
	not := map[string]string{}
	for _, name := range names {
		not[name] = "weakened"
	}
	text, err := json.Marshal(map[string]any{"name": "Stricter", "extends_default": true, "readiness": map[string]any{"do_not_trust": not}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(file, text, 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(file, list.All())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// goodTLS is TLS 1.3 alone, with one group and one signature scheme.
func goodTLS(group, signature string, primitives, signs []string) *tlsreport.Report {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true, Primitives: []string{"TLS-1.3"}}}}
	report.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: group, Primitives: primitives}}
	report.SignatureSchemes.TLS13 = []tlsreport.SchemeReport{{Name: signature, Primitives: signs}}
	return report
}

func hybridTLS() *tlsreport.Report {
	return goodTLS("X25519MLKEM768", "mldsa65", []string{"X25519", "ML-KEM-768"}, []string{"ML-DSA-65"})
}

func sshLists(names ...string) (algorithms []sshreport.AlgorithmReport) {
	for _, name := range names {
		algorithms = append(algorithms, sshreport.AlgorithmReport{Name: name, Primitives: sshreport.KeyExchangePrimitives(name)})
	}
	return algorithms
}

var mlkemIKE = []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(36)} // ML-KEM-768

func TestServersFollowTrust(t *testing.T) {
	required := true
	const refused = " is not trusted by the policy file"
	for _, c := range []struct {
		name  string
		fill  func(*netreport.Server)
		plain string // the harvest line with the built-in policy
		not   []string
		want  string // and with these not trusted
	}{
		{"TLS", func(r *netreport.Server) { r.TLS = hybridTLS() }, "protected (X25519MLKEM768)", []string{"lattice"}, "exposed (X25519MLKEM768" + refused + ")"},
		{"TLS, another size", func(r *netreport.Server) { r.TLS = hybridTLS() }, "protected (X25519MLKEM768)", []string{"ML-KEM-1024"}, "protected (X25519MLKEM768)"},
		{"TLS, signatures only", func(r *netreport.Server) { r.TLS = hybridTLS() }, "protected (X25519MLKEM768)", []string{"ML-DSA"}, "protected (X25519MLKEM768)"},
		{"QUIC beside TLS", func(r *netreport.Server) {
			r.TLS, r.QUICScan = hybridTLS(), &netreport.Server{Protocol: "quic", TLS: hybridTLS()}
		}, "protected (X25519MLKEM768)", []string{"ML-KEM"}, "exposed (X25519MLKEM768" + refused + ")"},
		{"SQL Server", func(r *netreport.Server) { r.StartTLS, r.MSSQLStrict = netreport.StartTLSMSSQL, hybridTLS() }, "protected (X25519MLKEM768)", []string{"ML-KEM"}, "exposed (X25519MLKEM768" + refused + ")"},
		{"VNC", func(r *netreport.Server) {
			r.TLS, r.VNC = hybridTLS(), &vncreport.Report{SecurityTypes: []vncreport.TypeReport{{ID: 19, Name: "VeNCrypt"}, {ID: 260, Name: "X509None", Subtype: true}}}
		}, "protected (X25519MLKEM768)", []string{"ML-KEM"}, "exposed (X25519MLKEM768" + refused + ")"},
		{"SSH, all of it", func(r *netreport.Server) {
			r.SSH = &sshreport.Report{KeyExchange: sshLists("mlkem768x25519-sha256", "sntrup761x25519-sha512")}
		}, "protected (mlkem768x25519-sha256, sntrup761x25519-sha512)", []string{"lattice"}, "exposed (mlkem768x25519-sha256, sntrup761x25519-sha512 are not trusted by the policy file)"},
		{"SSH, part of it", func(r *netreport.Server) {
			r.SSH = &sshreport.Report{KeyExchange: sshLists("mlkem768x25519-sha256", "sntrup761x25519-sha512")}
		}, "protected (mlkem768x25519-sha256, sntrup761x25519-sha512)", []string{"sntrup761"}, "partly protected (offers mlkem768x25519-sha256; still accepts sntrup761x25519-sha512 (not trusted by the policy file))"},
		{"IKE", func(r *netreport.Server) {
			r.IKE = &ikereport.Report{IKEv2Supported: true, PostQuantumRequired: &required, PostQuantumKeyExchange: mlkemIKE}
		}, "protected (ML-KEM-768 required)", []string{"ML-KEM-768"}, "exposed (ML-KEM-768" + refused + ")"},
		{"IKE, one size of two", func(r *netreport.Server) {
			r.IKE = &ikereport.Report{IKEv2Supported: true, PostQuantumRequired: &required, PostQuantumKeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(36), ikereport.DescribeKeyExchange(37)}}
		}, "protected (ML-KEM-768, ML-KEM-1024 required)", []string{"ML-KEM-768"}, "partly protected (ML-KEM-1024; also accepted: ML-KEM-768" + refused + ")"},
	} {
		report := emptyServer()
		c.fill(report)
		judge.Server(policy.Default(list.All()), report)
		if got := list.All().ServerSummary(report).Harvest.String(); got != c.plain {
			t.Errorf("%s, built-in policy:\n got %s\nwant %s", c.name, got, c.plain)
		}
		judge.Server(policyWithout(t, c.not...), report)
		got := list.All().ServerSummary(report)
		if got.Harvest.String() != c.want {
			t.Errorf("%s, without %v:\n got %s\nwant %s", c.name, c.not, got.Harvest, c.want)
		}
		// The narrower question must agree: "yes" only if something is left.
		for _, s := range list.All().Servers {
			if s.Present(report) {
				if ready := s.Readiness(report).Answer; (ready == hostreport.ReadyYes) == (got.Harvest.State == judgement.Exposed) {
					t.Errorf("%s, without %v: answer %q and summary %q disagree", c.name, c.not, ready, got.Harvest.State)
				}
				break
			}
		}
	}
}

// TestCertificatesFollowTrust: SLH-DSA is not lattice-based, so it still
// proves a server when lattice algorithms are not trusted.
func TestCertificatesFollowTrust(t *testing.T) {
	for signs, want := range map[string]string{
		"ML-DSA-65":         "not post-quantum (scheme is not trusted by the policy file)",
		"SLH-DSA-SHA2-192s": "post-quantum",
	} {
		report := emptyServer()
		report.TLS = goodTLS("X25519MLKEM768", "scheme", []string{"X25519", "ML-KEM-768"}, []string{signs})
		judge.Server(policyWithout(t, "lattice"), report)
		if got := list.All().ServerSummary(report).Certificate.String(); got != want {
			t.Errorf("%s: got %q, want %q", signs, got, want)
		}
	}
}

func TestClientsFollowTrust(t *testing.T) {
	for name, fill := range map[string]func(*netreport.Client){
		"TLS": func(r *netreport.Client) {
			r.TLS = &tlsreport.ClientReport{ProtocolVersions: hybridTLS().ProtocolVersions, Groups: hybridTLS().KeyExchange.TLS13Groups}
		},
		"SSH": func(r *netreport.Client) {
			r.SSH = &sshreport.ClientReport{KeyExchange: sshLists("mlkem768x25519-sha256")}
		},
		"IKE": func(r *netreport.Client) {
			r.IKE = &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{Number: 1, KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(31)},
				AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Algorithms: mlkemIKE}}}}}
		},
	} {
		report := emptyClient()
		fill(report)
		judge.Client(policy.Default(list.All()), report)
		if got := list.All().ClientSummary(report).Harvest; got.State != judgement.Protected {
			t.Errorf("%s, built-in policy: got %s", name, got)
		}
		judge.Client(policyWithout(t, "lattice"), report)
		if got := list.All().ClientSummary(report).Harvest; got.State != judgement.Exposed || !strings.Contains(got.Reason, "not trusted by the policy file") {
			t.Errorf("%s, without lattice: got %s", name, got)
		}
		for _, s := range list.All().Clients {
			if s.Present(report) && s.Readiness(report).Answer != hostreport.ReadyNo {
				t.Errorf("%s, without lattice: answer %+v", name, s.Readiness(report))
			}
		}
	}
}

// readyHost is a machine with one of everything that can be ready, each
// resting on lattice cryptography except the WireGuard tunnel.
func readyHost() *hostreport.Report {
	report := emptyHost()
	report.ReadinessFacts = &hostreport.ReadinessFacts{}
	report.Libraries = []softwarereport.Library{
		{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib/libcrypto.so.3", FoundBy: "library folder"},
		{Name: "NSS", UpstreamVersion: "3.124", Path: "/usr/lib/libnss3.so", FoundBy: "library folder"},
		{Name: "libssh", UpstreamVersion: "0.12.2", Path: "/usr/lib/libssh.so.4", FoundBy: "library folder"},
	}
	report.GoPrograms = []goreport.Program{{Path: "/usr/bin/tool", GoVersion: "go1.27.3", UsesTLS: true}}
	report.SSHServers = []opensshreport.Server{{Path: "/etc/ssh/sshd_config", Program: "/usr/sbin/sshd", Version: "10.0"}}
	report.SSHClients = []opensshreport.Client{{Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.0", KexSetting: "mlkem768x25519-sha256"}}
	report.SChannel = &windowsreport.SChannel{WindowsBuild: 29706, Groups: []windowsreport.SChannelEntry{{Name: "X25519MLKEM768", Status: windowsreport.StatusEnabled, Primitives: []string{"X25519", "ML-KEM-768"}}}}
	report.VPNSoftware = []vpnreport.Program{{Name: "strongSwan", Version: "6.0.6", Program: "/usr/sbin/charon-systemd"}}
	report.VPN = &vpnreport.Settings{
		IPsec: []vpnreport.IPsecConnection{{Software: "strongSwan", Name: "office", IKEVersion: "IKEv2", Proposals: "aes256-sha256-x25519-ke1_mlkem768",
			KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(31), ikereport.DescribeKeyExchange(36)}}},
		WireGuard: []vpnreport.WireGuardTunnel{{Name: "wg0", Source: "wg-quick", Peers: 1, PeersWithPresharedKey: 1}},
	}
	report.Certificates = []certreport.MachineCertificate{{Subject: "CN=pq.example", SelfSigned: true, SHA256Fingerprint: "00", NotAfter: report.ScanStarted.AddDate(1, 0, 0),
		PublicKey: certinfo.PublicKeyReport{Algorithm: "ML-DSA-65"}, SignatureAlgorithm: "ML-DSA-65"}}
	report.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{{Port: 443, Programs: []string{"nginx"}, Service: "HTTPS (TLS)", TLS: hybridTLS()}}}
	return report
}

func TestHostsFollowTrust(t *testing.T) {
	report := readyHost()
	judge.Host(list.All(), policy.Default(list.All()), report)
	plain := report.PQReadiness.Parts
	for _, part := range plain {
		if part.PostQuantum != hostreport.ReadyYes {
			t.Errorf("the sample is not ready: %s: %s (%s)", part.What, part.PostQuantum, part.Why)
		}
	}

	judge.Host(list.All(), policyWithout(t, "lattice"), report)
	if len(report.PQReadiness.Parts) != len(plain) {
		t.Errorf("%d parts, and %d with the built-in policy", len(report.PQReadiness.Parts), len(plain))
	}
	for _, part := range report.PQReadiness.Parts {
		want := hostreport.ReadyNo
		if part.Name == "WireGuard" {
			want = hostreport.ReadyYes // a pre-shared key, which is symmetric
		}
		if part.PostQuantum != want {
			t.Errorf("%s: %s (%s), want %s", part.What, part.PostQuantum, part.Why, want)
		}
		if want == hostreport.ReadyNo && !strings.Contains(part.Why, "not trusted by the policy file") {
			t.Errorf("%s does not say why: %s", part.What, part.Why)
		}
		if strings.Contains(part.Why, "Cause") {
			t.Errorf("%s blames something else: %s", part.What, part.Why)
		}
	}
	// The verdicts agree with the answers.
	for _, item := range report.Verdicts.Items {
		switch item.Part {
		case softwarereport.PartLibrary, goreport.PartGoProgram, opensshreport.PartOpenSSHServer, opensshreport.PartOpenSSHClient:
			if item.Classification != policy.NonCompliant {
				t.Errorf("%s %s is %s", item.Part, item.Item, item.Classification)
			}
		}
	}

	// Without ML-KEM alone, the SSH programs that have sntrup761 as well are
	// still ready, and say what is not trusted. The client is set to ML-KEM.
	judge.Host(list.All(), policyWithout(t, "ML-KEM"), report)
	for _, part := range report.PQReadiness.Parts {
		if part.Protocol != hostreport.AnswerSSH {
			continue
		}
		want := hostreport.ReadyYes
		if part.Name == "OpenSSH client" {
			want = hostreport.ReadyNo
		}
		if part.PostQuantum != want || !strings.Contains(part.Why, "ML-KEM-768 is not trusted by the policy file") {
			t.Errorf("%s without ML-KEM: %s (%s)", part.What, part.PostQuantum, part.Why)
		}
	}
}

// TestCryptoPolicySizesFollowTrust: a library that follows a crypto policy
// rests on the groups that policy allows, not on the usual one.
func TestCryptoPolicySizesFollowTrust(t *testing.T) {
	report := emptyHost()
	report.ReadinessFacts = &hostreport.ReadinessFacts{}
	report.Libraries = []softwarereport.Library{{Name: "NSS", UpstreamVersion: "3.124", Path: "/usr/lib64/libnss3.so", FoundBy: "library folder", Package: &softwarereport.Package{Name: "nss"}}}
	report.CryptoPolicy = &cryptopolicyreport.Policy{Name: "LARGE", TLSGroups: []settingreport.Algorithm{{Name: "SECP384R1-MLKEM1024", Primitives: []string{"P-384", "ML-KEM-1024"}}}}
	for not, want := range map[string]string{"ML-KEM-768": hostreport.ReadyYes, "ML-KEM-1024": hostreport.ReadyNo} {
		judge.Host(list.All(), policyWithout(t, not), report)
		if part := report.PQReadiness.Parts[0]; part.PostQuantum != want {
			t.Errorf("without %s: %s (%s), want %s", not, part.PostQuantum, part.Why, want)
		}
	}
}

// TestSavedAnswerWithoutFactsIsDropped: an answer saved by an early release,
// without what it was worked out from, cannot follow a stricter policy, so
// none is given.
func TestSavedAnswerWithoutFactsIsDropped(t *testing.T) {
	report := emptyHost()
	report.PQReadiness = &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes)}
	judge.Host(list.All(), policy.Default(list.All()), report)
	if report.PQReadiness.Answer(hostreport.AnswerTLS) != hostreport.ReadyYes {
		t.Error("the built-in policy must keep the saved answer")
	}
	judge.Host(list.All(), policyWithout(t, "lattice"), report)
	if got := output.BriefHost(list.All(), report); got.Harvest.State != judgement.Unknown {
		t.Errorf("got %s", got.Harvest)
	}
}

// TestReportsSayWhatIsNotTrusted: every kind of readable report names it near
// the top when there is something, and says nothing when there is not.
func TestReportsSayWhatIsNotTrusted(t *testing.T) {
	const line = "lattice (ML-KEM, ML-DSA, sntrup761), by the policy file: weakened"
	spaces := regexp.MustCompile(`\s+`)
	for _, pol := range []*policy.Policy{policy.Default(list.All()), policyWithout(t, "lattice")} {
		server, client, host := emptyServer(), emptyClient(), readyHost()
		server.TLS = hybridTLS()
		client.SSH = &sshreport.ClientReport{KeyExchange: sshLists("mlkem768x25519-sha256")}
		judge.Server(pol, server)
		judge.Client(pol, client)
		judge.Host(list.All(), pol, host)
		for name, write := range map[string]func(*bytes.Buffer) error{
			"server text":     func(b *bytes.Buffer) error { return output.WriteText(list.All(), b, server) },
			"server HTML":     func(b *bytes.Buffer) error { return output.WriteHTML(list.All(), b, server) },
			"client Markdown": func(b *bytes.Buffer) error { return output.WriteClientMarkdown(list.All(), b, client) },
			"host text":       func(b *bytes.Buffer) error { return output.WriteHostText(list.All(), b, host) },
			"host HTML":       func(b *bytes.Buffer) error { return output.WriteHostHTML(list.All(), b, host) },
			"brief":           func(b *bytes.Buffer) error { writeBrief(b, "host", output.BriefHost(list.All(), host)); return nil },
		} {
			var b bytes.Buffer
			if err := write(&b); err != nil {
				t.Fatal(err)
			}
			text := spaces.ReplaceAllString(b.String(), " ")
			if got := strings.Contains(text, line); got != pol.Trust().Stricter() {
				t.Errorf("%s: says what is not trusted: %v, want %v", name, got, pol.Trust().Stricter())
			}
			// On a web page it has a line of its own.
			if own := strings.Contains(b.String(), `<p class="not-trusted">`); own != (pol.Trust().Stricter() && strings.HasSuffix(name, "HTML")) {
				t.Errorf("%s: a line of its own on a web page: %v", name, own)
			}
			if !pol.Trust().Stricter() && strings.Contains(strings.ToLower(text), "not trusted:") {
				t.Errorf("%s has an empty \"Not trusted\" line", name)
			}
		}
	}
}
