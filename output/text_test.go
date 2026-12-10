package output

// These tests build small example reports by hand and check that the text
// output contains the important lines.

import (
	"bytes"
	"github.com/clavesight/clavesight/host/hostscan"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/protocols/httpcheck"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/oraclescan"
	"github.com/clavesight/clavesight/protocols/pptpscan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/scanner"
)

func TestWriteTextTLS(t *testing.T) {
	report := &scanner.Report{
		Target:            scanner.Target{Host: "example.test", Port: "443", IPAddress: "192.0.2.1"},
		Protocol:          scanner.ProtocolTLS,
		StartTLS:          "ldap",
		Service:           "LDAP (StartTLS)",
		ProtocolDetection: "detected automatically",
		ScanStarted:       time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC),
		Policy:            &scanner.PolicyInfo{Name: "Test policy", Version: "1", Source: "built-in"},
		TLS: &tlsscan.Report{
			NonCompliant:       []string{"Certificate key: ECDSA P-256 (moving away from P-256)"},
			NotCoveredByPolicy: []string{"Cipher suite: TLS_MYSTERY"},
			ProtocolVersions: []tlsscan.VersionReport{
				{Version: "TLS 1.2", Supported: true},
				{Version: "TLS 1.0", Supported: false},
			},
			KeyExchange: tlsscan.KeyExchangeReport{
				TLS13Groups:     []tlsscan.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum"}},
				LegacyDHEGroups: []tlsscan.DHEGroupReport{{Bits: 2048, Classification: "acceptable"}},
			},
			CipherSuites: []tlsscan.CipherSuiteListing{{
				Version: "TLS 1.2",
				Suites:  []tlsscan.CipherSuiteReport{{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Authentication: "RSA"}},
			}},
			Certificates: []tlsscan.CertificateReport{{
				Subject:           "CN=example.test",
				PublicKey:         tlsscan.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Classification: "non-compliant", Reason: "P-256: moving away from P-256"},
				VerificationError: "x509: certificate signed by unknown authority",
			}},
			Problems: []string{"something odd"},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	for _, want := range []string{
		"example.test port 443 (IP address 192.0.2.1)",
		"Service:    LDAP (StartTLS)",
		"Detection:  detected automatically",
		"TLS 1.0  no",
		"X25519MLKEM768",
		"TLS 1.2 and older: DHE prime sizes",
		"2048 bits  acceptable",
		"Policy:     Test policy, version 1 (built-in)",
		"NON-COMPLIANT FINDINGS\n----------------------\n  * Certificate key: ECDSA P-256",
		"NOT COVERED BY POLICY\n---------------------\n  * Cipher suite: TLS_MYSTERY",
		"ECDSA P-256 (256 bits) [non-compliant (P-256: moving away from P-256)]",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256  ECDHE",
		"ECDSA P-256 (256 bits)",
		"no: x509: certificate signed by unknown authority",
		"TLS 1.2 and older: ECDHE curves\n    (none found)",
		"* something odd",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

// TestWriteTextSQLServer checks that SQL Server's two TLS reports (TDS 7.x
// and strict TDS 8.0) are both shown, each under its own banner.
func TestWriteTextSQLServer(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "sql.test", Port: "1433", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolTLS,
		StartTLS: "mssql",
		Service:  "SQL Server (TLS inside TDS 7.x, and strict TDS 8.0)",
		Policy:   &scanner.PolicyInfo{Name: "Test policy", Source: "built-in"},
		TLS: &tlsscan.Report{
			ProtocolVersions: []tlsscan.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: false}},
		},
		TLSStrict: &tlsscan.Report{
			ProtocolVersions: []tlsscan.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	usual := strings.Index(text, "# SQL SERVER, USUAL ENCRYPTION (TDS 7.x: TLS INSIDE TDS PACKETS) #")
	strict := strings.Index(text, "# SQL SERVER, STRICT ENCRYPTION (TDS 8.0: TLS FROM THE FIRST BYTE) #")
	if usual < 0 || strict < 0 || strict < usual {
		t.Fatalf("banners missing or out of order\n--- output ---\n%s", text)
	}
	if !strings.Contains(text[usual:strict], "TLS 1.3  no") {
		t.Errorf("TDS 7.x part should show TLS 1.3 unsupported\n%s", text[usual:strict])
	}
	if !strings.Contains(text[strict:], "TLS 1.3  yes") {
		t.Errorf("strict part should show TLS 1.3 supported\n%s", text[strict:])
	}
}

func TestWriteTextOracle(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "db.test", Port: "1521", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolOracle,
		Service:  "Oracle Database (Oracle Net, no TLS)",
		Policy:   &scanner.PolicyInfo{Name: "Test policy", Source: "built-in"},
		Oracle: &oraclescan.Report{
			ListenerDetected: true,
			ListenerReply:    "refused the connection (error 12514: unknown service), as expected",
			ListenerVersion:  "19.0.0.0.0",
			Encryption:       "Native Network Encryption or none",
			Primitives:       []string{"Oracle-NNE"},
			Classification:   "non-compliant",
			Reason:           "Oracle-NNE: not quantum-safe",
			NonCompliant:     []string{"Encryption: Oracle Net without TLS (Oracle-NNE: not quantum-safe)"},
			Notes:            []string{"Use TCPS."},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"ORACLE NET LISTENER",
		"Listener found:    yes",
		"Listener version:  19.0.0.0.0",
		"Encryption:        Native Network Encryption or none [non-compliant (Oracle-NNE: not quantum-safe)]",
		"* Encryption: Oracle Net without TLS",
		"* Use TCPS.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextPPTP(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "vpn.test", Port: "1723", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolPPTP,
		Service:  "PPTP VPN",
		Policy:   &scanner.PolicyInfo{Name: "Test policy", Source: "built-in"},
		PPTP: &pptpscan.Report{
			ServerDetected:  true,
			ServerReply:     "accepted the control connection",
			ProtocolVersion: "1.0",
			Vendor:          "Linux",
			Security:        "no public-key cryptography: MS-CHAPv2 login, MPPE (RC4) encryption",
			Primitives:      []string{"PPTP"},
			Classification:  "non-compliant",
			Reason:          "PPTP: broken",
			NonCompliant:    []string{"VPN protocol: PPTP (PPTP: broken)"},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"PPTP VPN SERVER",
		"Server found:       yes",
		"Vendor:             Linux",
		"Host name:          (none)",
		"Security:           no public-key cryptography: MS-CHAPv2 login, MPPE (RC4) encryption [non-compliant (PPTP: broken)]",
		"* VPN protocol: PPTP (PPTP: broken)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextSSH(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "example.test", Port: "22", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolSSH,
		SSH: &sshscan.Report{
			ServerBanner: "SSH-2.0-OpenSSH_10.0",
			KeyExchange:  []sshscan.AlgorithmReport{{Name: "mlkem768x25519-sha256", Type: "hybrid post-quantum", Description: "ML-KEM-768 combined with X25519"}},
			HostKeys: []sshscan.HostKeyReport{{
				KeyType: "ssh-rsa", Algorithm: "RSA", Bits: 3072,
				SHA256Fingerprint: "SHA256:abc", UsedFor: []string{"rsa-sha2-512", "rsa-sha2-256"},
			}},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	for _, want := range []string{
		"SSH-2.0-OpenSSH_10.0",
		"mlkem768x25519-sha256  hybrid post-quantum",
		"RSA 3072 bits",
		"rsa-sha2-512, rsa-sha2-256",
		"PROBLEMS\n--------\n  (none)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextIKE(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "vpn.example.test", Port: "500", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolIKE,
		Service:  "IKE / IPsec VPN (UDP)",
		IKE: &ikescan.Report{
			IKEv2Supported: true,
			IKEv1:          "IKEv1 is enabled: the server answered in IKEv1",
			NonCompliant:   []string{"Encryption: 3DES (64-bit block size; deprecated)"},
			Encryption: []ikescan.AlgorithmReport{
				{Name: "AES-GCM-16 (256-bit key)", Classification: "recommended"},
				{Name: "3DES", Classification: "non-compliant", Reason: "64-bit block size; deprecated"},
			},
			ServerChoice: &ikescan.ServerChoiceReport{Encryption: "AES-GCM-16 (256-bit key)", PRF: "HMAC-SHA2-256", KeyExchange: "Curve25519"},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Service:    IKE / IPsec VPN (UDP)",
		"IKEv1:  IKEv1 is enabled",
		"* Encryption: 3DES (64-bit block size; deprecated)",
		"3DES                      non-compliant (64-bit block size; deprecated)",
		"Key exchange:  Curve25519",
		"POST-QUANTUM KEY EXCHANGE (additional key exchange)\n---------------------------------------------------\n  (none found)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output is missing %q\n--- output ---\n%s", want, text)
		}
	}
}

func TestWriteTextRedirect(t *testing.T) {
	report := &scanner.Report{
		Target:  scanner.Target{Host: "vpn.example.test", Port: "443", IPAddress: "192.0.2.1"},
		Service: "HTTPS (TLS)",
		Policy:  &scanner.PolicyInfo{Name: "Test policy", Source: "built-in"},
		TLS:     &tlsscan.Report{},
		HTTPS: &httpcheck.Report{Requested: "https://vpn.example.test/", Status: "302 Found",
			Location: "https://gw2.example.test/portal", LocationSource: "javascript", RedirectNote: "scanned: see the redirect target's report"},
		RedirectScan: &scanner.Report{
			Target:            scanner.Target{Host: "gw2.example.test", Port: "443", IPAddress: "192.0.2.2"},
			ProtocolDetection: "followed an HTTPS redirect from vpn.example.test port 443",
			Policy:            &scanner.PolicyInfo{Name: "Test policy", Source: "built-in"},
			TLS:               &tlsscan.Report{},
			HTTPS:             &httpcheck.Report{Requested: "https://gw2.example.test/", Status: "200 OK"},
		},
	}
	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"HTTPS REQUEST", "Redirects to:", "https://gw2.example.test/portal", "JavaScript in the page", "302 Found",
		"REDIRECT TARGET: GW2.EXAMPLE.TEST PORT 443", "gw2.example.test port 443 (IP address 192.0.2.2)",
		"followed an HTTPS redirect", "200 OK",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestWriteHostText(t *testing.T) {
	report := &hostscan.Report{Mode: "host",
		Machine: hostscan.Machine{HostName: "web01", OS: "linux", Architecture: "amd64", OSName: "Red Hat Enterprise Linux 9.9 (Plow)",
			OSID: "rhel", OSVersion: "9.9", MachineID: "0123456789abcdef", MachineIDSource: "system",
			Addresses: []string{"10.0.0.5", "2001:db8::5"}, Administrator: "no"},
		Libraries: []hostscan.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3",
			Package:        &hostscan.Package{Manager: "rpm", Name: "openssl-libs", Version: "3.5.9-1.el9_9"},
			Classification: "recommended"}},
		NonCompliant: []string{}, Notes: []string{"a note"}, Problems: []string{},
		FIPSMode: "off", PackageManager: "rpm",
		Packages: []hostscan.Package{{Manager: "rpm", Name: "crypto-policies", Version: "20260714-1.git65b74f7.el9"}},
		CryptoPolicy: &hostscan.CryptoPolicy{Name: "DEFAULT:PQ", Files: []string{"/etc/crypto-policies/back-ends/opensslcnf.config"},
			TLSVersions:         []hostscan.Algorithm{{Name: "TLS 1.2", Classification: "acceptable", Reason: "TLS-1.2: TLS 1.3 is preferred"}},
			TLSGroupsNote:       "not set by the policy: OpenSSL's own default groups apply",
			TLSSignatureSchemes: []hostscan.Algorithm{{Name: "rsa_pkcs1_sha1 (legacy)", Classification: "non-compliant", Reason: "SHA-1"}}},
		OpenSSLConfigs: []hostscan.OpenSSLConfig{{Path: "/etc/pki/tls/openssl.cnf", Libraries: []string{"/usr/lib64/libcrypto.so.3"},
			UsesCryptoPolicy: true, Providers: []string{"default"}, Includes: []string{"/etc/pki/tls/openssl.d"}}},
		TrustStores: []hostscan.TrustStore{{Kind: "system", Path: "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			AlsoAt: []string{"/etc/pki/tls/cert.pem"}, UsedBy: []string{"/usr/lib64/libcrypto.so.3"}, ExpiredLeftOut: 2,
			Roots: []hostscan.TrustedRoot{
				{Subject: "CN=Fine Root", PublicKey: tlsscan.PublicKeyReport{Algorithm: "Ed25519", Classification: "recommended"}},
				{Subject: "CN=P-256 Root", PublicKey: tlsscan.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256",
					Classification: "non-compliant", Reason: "P-256 CA"}}}}},
		RefusedCAs: []hostscan.RefusedCAs{{Path: "/etc/pki/ca-trust/source/blocklist", Count: 1}}}
	var text strings.Builder
	if err := WriteHostText(&text, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CLAVESIGHT HOST REPORT", "web01", "0123456789abcdef (from system)",
		"Red Hat Enterprise Linux 9.9 (Plow) (rhel)", "10.0.0.5, 2001:db8::5", "Administrator:", "no",
		"OpenSSL", "3.5.9", "OpenSSL (/usr/lib64/libcrypto.so.3): package openssl-libs 3.5.9-1.el9_9", "recommended",
		"FIPS mode:", "Packages from:", "OTHER CRYPTOGRAPHY PACKAGES", "crypto-policies", "20260714-1.git65b74f7.el9",
		"CRYPTO POLICY: DEFAULT:PQ", "TLS 1.2", "acceptable (TLS-1.2: TLS 1.3 is preferred)", "(not set by the policy: OpenSSL's own default groups apply)",
		"rsa_pkcs1_sha1 (legacy)", "non-compliant (SHA-1)",
		"OPENSSL CONFIGURATION: /etc/pki/tls/openssl.cnf", "Uses the crypto policy:", "Providers switched on:", "default",
		"TRUST STORES", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (system)", "2; left out: 2 expired",
		"Same list at:  /etc/pki/tls/cert.pem", "Roots needing attention", "CN=P-256 Root", "non-compliant (P-256 CA)",
		"CAs refused on purpose", "/etc/pki/ca-trust/source/blocklist:  1",
		"NOTES", "* a note", "PROBLEMS", "(none)"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("missing %q in:\n%s", want, text.String())
		}
	}
	if strings.Contains(text.String(), "CN=Fine Root") {
		t.Error("a root needing no attention is listed in the text")
	}
}

// TestWriteTextRemovesControlCharacters checks that a server cannot send
// codes to the terminal through its banner, or add lines of its own to the
// report through a certificate field.
func TestWriteTextRemovesControlCharacters(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "example.test", Port: "22", IPAddress: "192.0.2.1"},
		Protocol: scanner.ProtocolSSH,
		Policy:   &scanner.PolicyInfo{Name: "Test policy"},
		SSH: &sshscan.Report{
			ServerBanner: "SSH-2.0-Evil\x1b]0;title\x07\x1b[2J\u009b31m",
			Problems:     []string{"first line\n  * a line of its own"},
		},
	}

	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\u009b"} {
		if strings.Contains(text, bad) {
			t.Errorf("the report still holds the control character %q:\n%s", bad, text)
		}
	}
	if !strings.Contains(text, "SSH-2.0-Evil") {
		t.Errorf("the banner is missing:\n%s", text)
	}
	if strings.Contains(text, "\n  * a line of its own") {
		t.Errorf("a problem's line break started a new line in the report:\n%s", text)
	}
}

// A DTLS report is worded for DTLS, and has no empty DTLS 1.3 sections.
func TestWriteTextDTLS(t *testing.T) {
	report := &scanner.Report{
		Target:   scanner.Target{Host: "coap.test", Port: "5684", IPAddress: "192.0.2.5"},
		Protocol: scanner.ProtocolDTLS,
		TLS: &tlsscan.Report{
			ProtocolVersions: []tlsscan.VersionReport{{Version: "DTLS 1.2", Supported: true}, {Version: "DTLS 1.3"}},
			KeyExchange: tlsscan.KeyExchangeReport{
				LegacyECDHECurves: []tlsscan.GroupReport{{ID: "0x0017", Name: "secp256r1 (P-256)"}},
			},
		},
	}
	var out bytes.Buffer
	if err := WriteText(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"DTLS 1.2 and older: ECDHE curves", "DTLS 1.2 and older: DHE prime sizes", "\n  DTLS 1.2\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"TLS 1.3 groups", "\n  TLS 1.", "DTLS 1.3 groups", "\n  DTLS 1.3\n"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("unexpected %q in:\n%s", unwanted, text)
		}
	}
}

// TestSignatureNote checks the sentence under the signature schemes heading
// for a classical certificate, a post-quantum one, and both.
func TestSignatureNote(t *testing.T) {
	classical := tlsscan.SchemeReport{Name: "ecdsa_secp256r1_sha256", Primitives: []string{"ECDSA", "P-256"}}
	post := tlsscan.SchemeReport{Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}
	cases := []struct {
		schemes []tlsscan.SchemeReport
		want    string
	}{
		{[]tlsscan.SchemeReport{classical}, "need a post-quantum certificate"},
		{[]tlsscan.SchemeReport{post}, "signs with a post-quantum certificate"},
		{[]tlsscan.SchemeReport{post, classical}, "also accepts classical"},
	}
	for _, c := range cases {
		if got := signatureNote(c.schemes); !strings.Contains(got, c.want) {
			t.Errorf("signatureNote = %q, want it to contain %q", got, c.want)
		}
	}
}
