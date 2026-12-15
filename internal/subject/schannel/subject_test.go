package schannel_test

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/schannel"
)

// sampleSChannel is SChannel as Windows Server 2025 (build 26100) has it
// with nothing changed (shortened lists), as package sysconfig gives it.
func sampleSChannel() *schannel.SChannel {
	defaultSetting := "Windows default (build 26100)"
	s := &schannel.SChannel{
		Build:                26100,
		CipherSuitesFrom:     "Windows' own list",
		GroupsFrom:           "Windows' own list",
		SignatureSchemesFrom: "Windows' own list",
		Protocols: []schannel.SChannelSetting{
			{Name: "SSL 3.0", Side: "server", Status: schannel.StatusDisabled, Setting: defaultSetting, Primitives: []string{"SSL-3.0"}},
			{Name: "SSL 3.0", Side: "client", Status: schannel.StatusDisabled, Setting: defaultSetting, Primitives: []string{"SSL-3.0"}},
			{Name: "TLS 1.0", Side: "server", Status: schannel.StatusEnabled, Setting: defaultSetting, Primitives: []string{"TLS-1.0"}},
			{Name: "TLS 1.0", Side: "client", Status: schannel.StatusEnabled, Setting: defaultSetting, Primitives: []string{"TLS-1.0"}},
			{Name: "TLS 1.3", Side: "server", Status: schannel.StatusEnabled, Setting: defaultSetting, Primitives: []string{"TLS-1.3"}},
			{Name: "TLS 1.3", Side: "client", Status: schannel.StatusEnabled, Setting: defaultSetting, Primitives: []string{"TLS-1.3"}},
		},
		CipherSuites: []schannel.SChannelSetting{
			{Name: "TLS_AES_256_GCM_SHA384", Status: schannel.StatusEnabled},
			{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Status: schannel.StatusEnabled},
			{Name: "TLS_RSA_WITH_AES_256_GCM_SHA384", Status: schannel.StatusEnabled},
			{Name: "TLS_RSA_WITH_NULL_SHA256", Status: schannel.StatusOnRequest},
		},
		Groups:           []schannel.SChannelSetting{{Name: "curve25519", Status: schannel.StatusEnabled}, {Name: "NistP256", Status: schannel.StatusEnabled}},
		SignatureSchemes: []schannel.SChannelSetting{{Name: "RSAE-PSS/SHA256", Status: schannel.StatusEnabled}, {Name: "RSA/SHA1", Status: schannel.StatusEnabled}},
		KeySizes: []schannel.SChannelKeySize{
			{Name: "Diffie-Hellman, as a client", Bits: 1024, Setting: "Windows default"},
			{Name: "RSA key exchange, as a client", Bits: 1024, Setting: "Windows default"},
		},
		OtherSettings: []string{},
		Keys:          []string{`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`},
	}
	return s
}

func TestDescribeAndJudge(t *testing.T) {
	report := &hostreport.Report{SChannel: schannel.Describe(sampleSChannel())}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)
	class := func(report *hostreport.Report, part, item string) string {
		return report.Verdicts.Of(part, item).Classification
	}
	s := report.SChannel

	if g := s.Groups[0]; g.Name != "x25519" || g.WindowsName != "curve25519" || class(report, hostreport.PartSChannelGroup, g.Name) != policy.NonCompliant {
		t.Errorf("group = %+v", g)
	}
	if sig := s.SignatureSchemes[1]; sig.Name != "rsa_pkcs1_sha1 (legacy)" || class(report, hostreport.PartSChannelScheme, sig.Name) != policy.NonCompliant {
		t.Errorf("signature = %+v", sig)
	}
	version := func(p hostreport.SChannelEntry) string {
		return class(report, hostreport.PartSChannelProtocol, hostreport.ProtocolSideItem(p.Name, p.Side))
	}
	if p := s.Protocols[0]; version(p) != "" {
		t.Errorf("a disabled version was classified: %+v", p)
	}
	if p := s.Protocols[2]; version(p) != policy.NonCompliant {
		t.Errorf("TLS 1.0 = %+v", p)
	}
	// RSA key exchange is on, so its smallest key is assessed; no
	// Diffie-Hellman suite is on, so that one is not.
	size := func(k hostreport.SChannelKeySize) string {
		return class(report, hostreport.PartSChannelKeySize, hostreport.KeySizeItem(k.Name, k.Bits))
	}
	if k := s.KeySizes[1]; size(k) != policy.NonCompliant {
		t.Errorf("RSA size = %+v", k)
	}
	if k := s.KeySizes[0]; size(k) != "" || len(k.Primitives) != 0 {
		t.Errorf("DH size assessed with no DHE suites: %+v", k)
	}

	findings := strings.Join(report.Verdicts.NonCompliant, "\n")
	for _, want := range []string{
		"SChannel: allows TLS 1.0 (server) (Windows default (build 26100)) (TLS-1.0:",
		"allows TLS 1.0 (client) (Windows default (build 26100))",
		"allows cipher suite TLS_RSA_WITH_AES_256_GCM_SHA384 (RSA-key-transport:",
		"allows cipher suite TLS_RSA_WITH_NULL_SHA256 (only if an application asks for it)",
		"allows signature scheme rsa_pkcs1_sha1 (legacy)",
		"accepts keys down to 1024 bits for RSA key exchange, as a client (Windows default)",
	} {
		if !strings.Contains(findings, want) {
			t.Errorf("findings lack %q:\n%s", want, findings)
		}
	}
	if len(report.Verdicts.NotCovered) != 0 {
		t.Errorf("not covered: %v", report.Verdicts.NotCovered)
	}
}

func TestWindowsBuild(t *testing.T) {
	for version, want := range map[string]int{"26100.33650": 26100, "20348": 20348, "": 0, "x": 0} {
		if got := schannel.WindowsBuild(version); got != want {
			t.Errorf("%q = %d, want %d", version, got, want)
		}
	}
}

// TestPolicyNamesMatch keeps the subject's copy of the policy's "tls" name
// (it cannot import policy without a cycle) from drifting.
func TestPolicyNamesMatch(t *testing.T) {
	if schannel.PolicyTLS != policy.ProtocolTLS {
		t.Errorf("subject uses %q, policy uses %q", schannel.PolicyTLS, policy.ProtocolTLS)
	}
}
