package output

// These tests check the text form of client reports (listening mode).

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// baseClientReport is the part of a client report every test shares.
func baseClientReport() *netreport.Client {
	return &netreport.Client{
		Mode:              "client",
		ListeningOn:       "127.0.0.1:8443",
		Client:            netreport.ClientAddress{IPAddress: "192.0.2.7", Port: 50000},
		ProtocolDetection: "detected from the client's first message (a TLS handshake)",
		ConnectedAt:       time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Problems:          []string{},
		Verdicts:          &judgement.Verdicts{Policy: &policyinfo.Info{Name: "Test policy", Source: "built-in"}},
	}
}

func TestWriteClientTextTLS(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "tls"
	report.TLS = &tlsreport.ClientReport{
		ServerNameRequested: "www.example.test",
		ALPNProtocols:       []string{"h2", "http/1.1"},
		ProtocolVersions:    []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		CipherSuites:        []tlsreport.CipherSuiteReport{{ID: "0x1301", Name: "TLS_AES_128_GCM_SHA256"}},
		Groups:              []tlsreport.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}},
		KeyShares:           []tlsreport.KeyShareReport{{ID: "0x11EC", Name: "X25519MLKEM768", KeyBytes: 1216}},
		SignatureSchemes:    []tlsreport.SchemeReport{{ID: "0x0807", Name: "ed25519"}},
		Signals:             []string{"GREASE: random placeholder values"},
		Extensions:          []string{"server_name (0)", "key_share (51)"},
		Notes:               []string{"Everything is listed in the client's order of preference."},
		Problems:            []string{},
	}
	verdicts := judged([4]string{tlsreport.PartVersion, "TLS 1.3", "recommended", ""})
	verdicts.NonCompliant = []string{"Cipher suite: TLS_RSA_WITH_RC4_128_MD5 (RC4: broken)"}
	report.Verdicts.Subjects = map[string]*judgement.Report{"tls": verdicts}

	var text bytes.Buffer
	if err := WriteClientText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	output := text.String()
	for _, want := range []string{
		"CLAVESIGHT CLIENT REPORT",
		"192.0.2.7 port 50000",
		"www.example.test",
		"h2, http/1.1",
		"TLS_RSA_WITH_RC4_128_MD5",
		"X25519MLKEM768",
		"1216 bytes",
		"ed25519",
		"GREASE",
		"server_name (0), key_share (51)",
		"client's order of preference",
		"Harvest now, decrypt later:  protected (X25519MLKEM768)",
		"Certificates accepted:       not post-quantum",
		"Overall:                     not yet",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	// The client sent no separate certificate list, so no such section.
	if strings.Contains(output, "For certificates") {
		t.Error("empty certificate signature scheme section shown")
	}
}

func TestWriteClientTextSSHAndFailure(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ssh"
	report.SSH = &sshreport.ClientReport{
		ClientBanner:      "SSH-2.0-OpenSSH_10.0",
		KeyExchange:       []sshreport.AlgorithmReport{{Name: "mlkem768x25519-sha256"}},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: "ssh-ed25519"}},
		ExtensionMarkers:  []sshreport.AlgorithmReport{{Name: "kex-strict-c-v00@openssh.com", Description: "strict kex"}},
		Problems:          []string{},
	}
	var text bytes.Buffer
	_ = WriteClientText(list.All(), &text, report)
	for _, want := range []string{"SSH-2.0-OpenSSH_10.0", "mlkem768x25519-sha256", "HOST KEY ALGORITHMS", "kex-strict-c-v00@openssh.com"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("SSH output lacks %q", want)
		}
	}

	// A STARTTLS client shows the conversation before TLS.
	mail := baseClientReport()
	mail.Protocol, mail.StartTLS = "tls", "smtp"
	mail.StartTLSTranscript = []string{"server: 220 clavesight ESMTP ready", "client: EHLO laptop.test"}
	mail.TLS = &tlsreport.ClientReport{}
	text.Reset()
	_ = WriteClientText(list.All(), &text, mail)
	for _, want := range []string{"TLS (after SMTP STARTTLS)", "CONVERSATION BEFORE TLS (SMTP)", "client: EHLO laptop.test"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("STARTTLS output lacks %q", want)
		}
	}

	// A client that could not be read shows its problem.
	failed := baseClientReport()
	failed.Problems = []string{"the client sent something that is neither TLS nor SSH"}
	text.Reset()
	_ = WriteClientText(list.All(), &text, failed)
	if !strings.Contains(text.String(), "neither TLS nor SSH") || !strings.Contains(text.String(), "Protocol:      (none)") {
		t.Errorf("failure output:\n%s", text.String())
	}
}

func TestWriteClientTextIKE(t *testing.T) {
	report := baseClientReport()
	report.Protocol = "ike"
	report.IKE = &ikereport.ClientReport{
		Version: "IKEv2",
		Proposals: []ikereport.ClientProposal{{
			Number:      1,
			Encryption:  []ikereport.AlgorithmReport{{Name: "AES-GCM-16 (256-bit key)"}},
			KeyExchange: []ikereport.AlgorithmReport{{Name: "Curve25519"}},
			AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Round: 1, Optional: true,
				Algorithms: []ikereport.AlgorithmReport{{Name: "ML-KEM-768"}}}},
		}},
		KeyExchangeSent:  &ikereport.AlgorithmReport{Name: "Curve25519"},
		KeyExchangeBytes: 32,
		Features:         []string{"IKE fragmentation (RFC 7383)"},
		VendorIDs:        []string{"strongSwan (882fe56d6fd20dbc2251613b2ebe5beb)"},
		Problems:         []string{},
	}
	report.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ike": judged(
		[4]string{ikereport.PartProposalEncryption, ikereport.ProposalItem(1, "AES-GCM-16 (256-bit key)"), "recommended", ""})}}
	var text bytes.Buffer
	_ = WriteClientText(list.All(), &text, report)
	for _, want := range []string{"IKE version:", "IKEv2", "Curve25519 (32 bytes)", "PROPOSALS", "Proposal 1", "AES-GCM-16 (256-bit key)",
		"Additional key exchange 1 (optional)", "ML-KEM-768", "IKE fragmentation", "strongSwan"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("IKE output lacks %q:\n%s", want, text.String())
		}
	}

	v1 := baseClientReport()
	v1.Protocol = "ike"
	v1.IKE = &ikereport.ClientReport{Version: "IKEv1", IKEv1Mode: "Main Mode",
		IKEv1Transforms: []string{"AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"}, Problems: []string{}}
	v1.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ike": judged([4]string{ikereport.PartIKEv1, ikereport.IKEv1Item, "non-compliant", ""})}}
	text.Reset()
	_ = WriteClientText(list.All(), &text, v1)
	for _, want := range []string{"Main Mode [non-compliant]", "IKEv1 TRANSFORMS", "pre-shared key, MODP-2048"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("IKEv1 output lacks %q:\n%s", want, text.String())
		}
	}
}
