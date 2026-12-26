package main

// A safety net for adding a subject, like protocols_test.go but for the
// host report and for the list of subjects itself.
//
// A subject is added to the list (internal/subject/list) and then every
// report is expected to show it. Forgetting to give a new subject a sample
// here fails the test, so a subject cannot be left unchecked by accident:
// give it a sample.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/data/report/nodereport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// hostSample is a host report holding one subject's part only. marker is
// text that comes from that part, so seeing it in an output shows the
// output drew it.
type hostSample struct {
	subject string // the subject's Name
	marker  string
	fill    func(report *hostreport.Report)
}

// unjudgedSubjects are the subjects whose facts the policy has no rule for.
var unjudgedSubjects = map[string]bool{"dotnet-framework": true,
	"openssl-settings": true, "gnutls-settings": true, "nodejs": true, "winhttp": true, "macos-tls": true, "windows-crypto": true, "packages": true}

// noReadiness are the subjects that give no readiness part: they hold facts only.
var noReadiness = map[string]bool{"windows-crypto": true, "crypto-policy": true, "kerberos": true, "packages": true, "signing-keys": true, "trust-stores": true, "certificate-files": true}

// notInCBOM are the subjects whose facts are not in the CBOM.
var notInCBOM = map[string]bool{"winhttp": true, "macos-tls": true}

// answerOnly are the subjects that only declare an answer (subject.MachineAnswer)
// that other subjects' parts make up: they have no part of their own in the
// report, so there is nothing for a sample to fill in.
var answerOnly = map[string]bool{"tls-stacks": true, "ssh-stacks": true}

var hostSamples = []hostSample{
	{"disk", "/dev/sda3", func(r *hostreport.Report) {
		algorithm, primitives := diskreport.CipherName("aes-xts-plain64", 512)
		r.DiskEncryption = &diskreport.Encryption{Volumes: []diskreport.Volume{{
			Device: "/dev/sda3", MappedAs: "root", Format: "LUKS2", Cipher: "aes-xts-plain64", KeyBits: 512,
			Algorithm: algorithm, Primitives: primitives,
			Unlock: []diskreport.UnlockMethod{{Type: "tpm2", Detail: "bound to PCR 7", PublicKey: scalar.Yes, Primitives: []string{"P-256"}}},
		}}}
	}},
	{"openssh-server", "/etc/ssh/sample_sshd_config", func(r *hostreport.Report) {
		r.SSHServers = []opensshreport.Server{{
			Path: "/etc/ssh/sample_sshd_config", Files: []string{"/etc/ssh/sample_sshd_config"}, Program: "/usr/sbin/sshd", Version: "8.7",
			KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/sample_sshd_config",
			KeyExchange:       []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			HostKeyAlgorithms: []settingreport.Algorithm{},
			CiphersSetting:    "3des-cbc", CiphersSetIn: "/etc/ssh/sample_sshd_config", Ciphers: []settingreport.Algorithm{{Name: "3des-cbc", Primitives: []string{"3DES"}}},
			MACsSetting: "hmac-md5", MACsSetIn: "/etc/ssh/sample_sshd_config", MACs: []settingreport.Algorithm{{Name: "hmac-md5", Primitives: []string{"MD5"}}},
		}}
	}},
	{"openssh-client", "/etc/ssh/sample_config", func(r *hostreport.Report) {
		r.SSHClients = []opensshreport.Client{{
			Path: "/etc/ssh/sample_config", Files: []string{"/etc/ssh/sample_config"}, Program: "/usr/bin/ssh", Version: "8.7",
			KexSetting: "ecdh-sha2-nistp256", KexSetIn: "/etc/ssh/sample_config",
			KeyExchange:    []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			Overrides:      []opensshreport.ClientOverride{},
			CiphersSetting: "3des-cbc", CiphersSetIn: "/etc/ssh/sample_config", Ciphers: []settingreport.Algorithm{{Name: "3des-cbc", Primitives: []string{"3DES"}}},
			MACsSetting: "hmac-md5", MACsSetIn: "/etc/ssh/sample_config", MACs: []settingreport.Algorithm{{Name: "hmac-md5", Primitives: []string{"MD5"}}},
		}}
	}},
	{"schannel", "Windows build 26100", func(r *hostreport.Report) {
		on := func(name, side string) windowsreport.SChannelEntry {
			return windowsreport.SChannelEntry{Name: name, Side: side, Status: windowsreport.StatusEnabled, Setting: "Windows default (build 26100)", Primitives: []string{"TLS-1.0"}}
		}
		r.SChannel = &windowsreport.SChannel{
			WindowsBuild: 26100, RegistryKeys: []string{"SCHANNEL"}, DLL: `C:\Windows\System32\schannel.dll`,
			Protocols:    []windowsreport.SChannelEntry{on("TLS 1.0", "server"), on("TLS 1.0", "client")},
			CipherSuites: []windowsreport.SChannelEntry{}, Groups: []windowsreport.SChannelEntry{}, SignatureSchemes: []windowsreport.SChannelEntry{},
			KeySizes: []windowsreport.SChannelKeySize{},
		}
	}},
	{"dotnet-framework", "v4.0.30319", func(r *hostreport.Report) {
		r.DotNet = &dotnetreport.Framework{Version: "4.8", Settings: []dotnetreport.Setting{
			{Runtime: "v4.0.30319", Programs: "64-bit", SystemDefaultTLSVersions: "0", SchUseStrongCrypto: "0"}}}
	}},
	{"windows-crypto", "bcryptprimitives.dll", func(r *hostreport.Report) {
		r.WindowsCrypto = &windowsreport.Crypto{
			SystemFiles:   []windowsreport.File{{Name: "bcryptprimitives.dll", Path: `C:\Windows\System32\bcryptprimitives.dll`, Version: "10.0.26100.1", Role: "CNG"}},
			CNGAlgorithms: []windowsreport.CNGAlgorithm{{Name: "RSA", Kind: "encryption"}},
		}
	}},
	{"service-settings", "sample.conf", func(r *hostreport.Report) {
		r.ServiceSettings = []servicereport.Setting{{Service: "nginx", Programs: []string{"nginx"},
			File: "/etc/nginx/sample.conf", Line: 3, Name: "ssl_protocols", Value: "TLSv1.1 TLSv1.2"}}
	}},
	{"openssl-settings", "sample-run.cnf", func(r *hostreport.Report) {
		r.RunningOpenSSLConfigs = []opensslreport.RunningConfig{{Path: "/srv/sample-run.cnf", Programs: []string{"sample-app"},
			Read: true, Settings: []string{"Groups = X25519"}, DefaultSettings: []string{"Groups = X25519"}}}
	}},
	{"gnutls-settings", "sample-gnutls", func(r *hostreport.Report) {
		r.RunningGnuTLSConfigs = []gnutlsreport.Config{{Path: "/srv/sample-gnutls", Programs: []string{"sample-app"},
			Read: true, Settings: []string{"default-priority-string = NORMAL"}}}
	}},
	{"nodejs", "sample-node", func(r *hostreport.Report) {
		r.NodePrograms = []nodereport.Program{{Path: "/srv/sample-node", Option: "--tls-max-v1.2"}}
	}},
	{"openssl-settings", "sample-main.cnf", func(r *hostreport.Report) {
		r.OpenSSLConfigs = []opensslreport.Config{{Path: "/srv/sample-main.cnf", Libraries: []string{},
			DefaultSettings: []string{"Groups = X25519"}}}
	}},
	{"services", "sample-web", func(r *hostreport.Report) {
		r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{{
			Port: 8443, Address: "127.0.0.1", Programs: []string{"sample-web"}, Service: "HTTPS (TLS)",
			TLS: &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true, Primitives: []string{"TLS-1.2"}}}},
		}}}
	}},
	{"kerberos", "SAMPLE.REALM", func(r *hostreport.Report) {
		r.Kerberos = []kerberosreport.Setting{{Name: kerberosreport.Keys, File: "/etc/krb5kdc/kdc.conf", Realm: "SAMPLE.REALM",
			Types: []settingreport.Algorithm{{Name: "arcfour-hmac", Primitives: []string{"RC4", "HMAC-MD5"}}}}}
	}},
	{"winhttp", "WinHTTP (64-bit programs)", func(r *hostreport.Report) {
		r.WinHTTP = []windowsreport.WinHTTPSetting{{Programs: "64-bit", Protocols: []string{"TLS 1.0", "TLS 1.2"}}}
	}},
	{"macos-tls", "macOS 26.7.3", func(r *hostreport.Report) {
		r.Machine.OS, r.Machine.OSVersion = "darwin", "26.7.3"
	}},
	{"crypto-policy", "SAMPLE-POLICY", func(r *hostreport.Report) {
		r.CryptoPolicy = &cryptopolicyreport.Policy{
			Name: "SAMPLE-POLICY", Files: []string{"/etc/crypto-policies/state/current"},
			TLSVersions:          []settingreport.Algorithm{{Name: "TLS 1.2", Primitives: []string{"TLS-1.2"}}},
			TLSGroups:            []settingreport.Algorithm{{Name: "secp256r1", Primitives: []string{"ECDH", "P-256"}}},
			TLSSignatureSchemes:  []settingreport.Algorithm{},
			SSHServerKeyExchange: []settingreport.Algorithm{{Name: "ecdh-sha2-nistp256", Primitives: []string{"ECDH", "P-256"}}},
			SSHServerHostKeys:    []settingreport.Algorithm{},
		}
	}},
	{"packages", "Sample Crypto Tool", func(r *hostreport.Report) {
		r.PackageManager = "Windows installed programs"
		r.Packages = []softwarereport.Package{{Manager: "windows", Name: "Sample Crypto Tool", Version: "1.0", Publisher: "Example Ltd"}}
	}},
	{"signing-keys", "Sample Signing Key", func(r *hostreport.Report) {
		r.SigningKeys = []signingreport.Key{{
			Manager: "apt", Name: "Sample Signing Key", Algorithm: "RSA", Bits: 3072, Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
			TrustedBy: []signingreport.KeySource{{File: "/usr/share/keyrings/sample.gpg"}},
		}}
	}},
	{"trust-stores", "Sample Local Root CA", func(r *hostreport.Report) {
		r.TrustStores = []trustreport.Store{{
			Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AlsoAt: []string{}, UsedBy: []string{}, AddedLocally: 1,
			Roots: []trustreport.Root{{
				Subject: "CN=Sample Local Root CA", SHA256Fingerprint: "00ff", SignatureAlgorithm: "SHA256-RSA",
				NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(5, 0, 0),
				PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024}, Source: trustreport.SourceAddedLocally,
			}},
		}}
	}},
	{"machine-certificates", "sample.example.com", func(r *hostreport.Report) {
		r.Certificates = []certreport.MachineCertificate{{
			Store: "/etc/ssl/private/sample.pem", Owner: "machine", Subject: "CN=sample.example.com", Issuer: "CN=sample.example.com",
			NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(1, 0, 0), SelfSigned: true,
			SHA256Fingerprint: "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048},
			SignatureAlgorithm: "SHA256-RSA", KeyLocation: "/etc/ssl/private/sample.key", Chain: []certreport.Link{}, UsedBy: []certreport.Service{},
			PostQuantum: hostreport.ReadyNo, Why: "key RSA 2048 bits classical",
		}}
	}},
	{"certificate-files", "Sample File Certificate", func(r *hostreport.Report) {
		key := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024}
		r.CertificateFiles = []certreport.CertificateFile{{
			Path: "/srv/sample/server.crt", Owner: "machine", Format: "PEM", Subject: "CN=Sample File Certificate", Issuer: "CN=Sample File Certificate",
			NotBefore: r.ScanStarted.AddDate(-1, 0, 0), NotAfter: r.ScanStarted.AddDate(1, 0, 0), SelfSigned: true,
			SHA256Fingerprint: "0a1b2c", PublicKey: &key, SignatureAlgorithm: "SHA256-RSA", PrivateKey: "key file next to it: server.key",
		}}
	}},
	{"vpn", "strongSwan connection office", func(r *hostreport.Report) {
		r.VPN = &vpnreport.Settings{
			IPsec: []vpnreport.IPsecConnection{{
				Software: "strongSwan", Name: "office", File: "/etc/swanctl/swanctl.conf", IKEVersion: "IKEv2",
				Proposals: "aes256-sha256-modp2048", ProposalsSetIn: "/etc/swanctl/swanctl.conf",
				KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(14)},
				PostQuantum: hostreport.ReadyNo, Why: "no ML-KEM in its proposals",
			}},
			WireGuard: []vpnreport.WireGuardTunnel{{
				Name: "wg0", File: "/etc/wireguard/wg0.conf", Source: "wg-quick", Peers: 1,
				KeyExchange: []settingreport.Algorithm{{Name: "Curve25519", Primitives: []string{"X25519"}}},
			}},
		}
	}},
}

func emptyHost() *hostreport.Report {
	return &hostreport.Report{Machine: hostreport.Machine{HostName: "box.example", OS: "linux"}}
}

// TestEverySubjectHasASample fails when a subject is in the list but no
// sample fills in its part.
func TestEverySubjectHasASample(t *testing.T) {
	for _, s := range list.All().Hosts {
		if answerOnly[s.Name()] {
			continue
		}
		found := false
		for _, sample := range hostSamples {
			report := emptyHost()
			sample.fill(report)
			found = found || (sample.subject == s.Name() && s.Present(report))
		}
		if !found {
			t.Errorf("host subject %q has no sample in hostsubjects_test.go: add one", s.Name())
		}
	}
	for _, s := range list.All().Servers {
		found := false
		for _, sample := range serverSamples {
			report := emptyServer()
			sample.fill(report)
			found = found || s.Present(report)
		}
		if !found {
			t.Errorf("server subject %q has no sample in protocols_test.go: add one", s.Name())
		}
	}
}

func TestHostSubjectsReachEveryReport(t *testing.T) {
	for _, sample := range hostSamples {
		t.Run(sample.subject, func(t *testing.T) {
			report := emptyHost()
			sample.fill(report)
			// Judge and assess first, as a scan and clavesight report do.
			report.PQReadiness = readiness.Assess(list.All(), report)
			report.Verdicts = policy.Default(list.All()).JudgeHost(report)
			bare := emptyHost()
			bare.PQReadiness = readiness.Assess(list.All(), bare)
			bare.Verdicts = policy.Default(list.All()).JudgeHost(bare)

			for name, write := range map[string]func(*bytes.Buffer, *hostreport.Report) error{
				"text":     func(b *bytes.Buffer, r *hostreport.Report) error { return output.WriteHostText(list.All(), b, r) },
				"Markdown": func(b *bytes.Buffer, r *hostreport.Report) error { return output.WriteHostMarkdown(list.All(), b, r) },
				"HTML":     func(b *bytes.Buffer, r *hostreport.Report) error { return output.WriteHostHTML(list.All(), b, r) },
			} {
				var empty, filled bytes.Buffer
				if err := write(&empty, bare); err != nil {
					t.Fatal(err)
				}
				if err := write(&filled, report); err != nil {
					t.Fatal(err)
				}
				checkMarker(t, name+" report", sample.marker, empty.String(), filled.String())
			}
			if !notInCBOM[sample.subject] {
				checkMarker(t, "CBOM", sample.marker, asJSON(t, cbom.BuildHost(list.All(), bare)), asJSON(t, cbom.BuildHost(list.All(), report)))
			}

			if !unjudgedSubjects[sample.subject] && !strings.Contains(asJSON(t, report.Verdicts), `classification":"`) {
				t.Error("JudgeHost: nothing was judged")
			}
			protocol := ""
			for _, s := range list.All().Hosts {
				if s.Name() == sample.subject {
					protocol = s.ReadinessAnswer().Protocol
					if _, concluding := s.(subject.Concluding); concluding {
						protocol = "TLS" // worked out from the other parts
					}
					if stacked, ok := s.(subject.Stacked); ok {
						// Counted with the machine's TLS or SSH software.
						if parts := stacked.Stacks(report); len(parts) > 0 {
							protocol = parts[0].Protocol
						}
					}
				}
			}
			parts := 0
			for _, part := range report.PQReadiness.Parts {
				if part.Protocol == protocol {
					parts++
				}
			}
			if parts == 0 && !noReadiness[sample.subject] {
				t.Error("readiness: the subject gave no part")
			}
		})
	}
}

// TestFindingsAreNotListedTwice checks that a finding a subject shows in its
// own section is not listed again under OTHER NON-COMPLIANT FINDINGS
// (subject.Showing).
func TestFindingsAreNotListedTwice(t *testing.T) {
	for _, sample := range hostSamples {
		t.Run(sample.subject, func(t *testing.T) {
			report := emptyHost()
			sample.fill(report)
			report.PQReadiness = readiness.Assess(list.All(), report)
			report.Verdicts = policy.Default(list.All()).JudgeHost(report)
			var text bytes.Buffer
			if err := output.WriteHostText(list.All(), &text, report); err != nil {
				t.Fatal(err)
			}
			if _, again, found := strings.Cut(text.String(), "OTHER NON-COMPLIANT FINDINGS"); found {
				t.Errorf("findings listed a second time:%s", again)
			}
		})
	}
}
