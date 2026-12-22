package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/subject/disk/diskcrypt"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/schannel"
)

// TestDefaultPolicyCoversEverything checks that every building block any
// scanner can report is classified by the built-in policy, and that the
// built-in policy has no entries nothing uses.
func TestDefaultPolicyCoversEverything(t *testing.T) {
	p := Default(list.All())

	used := map[string]bool{}
	for _, list := range [][]string{catalogue.AllPrimitives(), tlsreport.AllPrimitives(), sshreport.AllPrimitives(), ikereport.AllPrimitives(), oraclereport.AllPrimitives(), pptpreport.AllPrimitives(), vncreport.AllPrimitives(), keyAndCertificatePrimitives(), dotnetprog.AllPrimitives(), schannel.AllPrimitives(), diskcrypt.AllPrimitives()} {
		for _, primitive := range list {
			used[primitive] = true
			if _, found := p.Primitives[primitive]; !found {
				t.Errorf("built-in policy does not classify primitive %q", primitive)
			}
		}
	}
	for _, primitive := range p.PrimitiveNames() {
		if !used[primitive] {
			t.Errorf("built-in policy classifies %q, but no scanner uses it", primitive)
		}
	}
}

func TestClassifyTakesTheWorst(t *testing.T) {
	p := Default(list.All())
	tests := []struct {
		primitives []string
		want       string
		wantReason string
	}{
		{[]string{"AES-256", "GCM"}, Compliant, ""},
		{[]string{"AES-256", "CBC"}, NotPreferred, "CBC: "},
		{[]string{"ECDHE", "RSA", "3DES", "CBC", "HMAC-SHA-1"}, NonCompliant, "3DES: 64-bit block size; deprecated; HMAC-SHA-1: deprecated"},
		// Unknown primitives make the result not covered...
		{[]string{"AES-256", "Mystery-Cipher"}, NotCovered, "not covered by the policy: Mystery-Cipher"},
		// ...unless something known is already non-compliant.
		{[]string{"3DES", "Mystery-Cipher"}, NonCompliant, "3DES:"},
		{nil, NotCovered, "not covered by the policy"},
	}
	for _, test := range tests {
		got := p.Classify(ProtocolTLS, "some algorithm", test.primitives)
		if got.Classification != test.want || !strings.Contains(got.Reason(), test.wantReason) {
			t.Errorf("Classify(%v) = %q (%q), want %q with reason containing %q",
				test.primitives, got.Classification, got.Reason(), test.want, test.wantReason)
		}
	}
}

func TestAlgorithmRuleWinsOverPrimitives(t *testing.T) {
	p := Default(list.All())
	p.Algorithms = map[string]map[string]Rule{
		ProtocolTLS: {"TLS_RSA_WITH_3DES_EDE_CBC_SHA": {Classification: NotPreferred, Reason: "temporary exception"}},
	}
	got := p.Classify(ProtocolTLS, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", []string{"3DES"})
	if got.Classification != NotPreferred || got.Reason() != "temporary exception" {
		t.Errorf("got %+v, want the algorithm rule", got)
	}
	// The rule is for TLS only.
	if got := p.Classify(ProtocolSSH, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", []string{"3DES"}); got.Classification != NonCompliant {
		t.Errorf("SSH classification = %q, want non-compliant", got.Classification)
	}
}

// classicalDefault is the built-in policy as it would be if classical
// public-key cryptography were allowed (RSA, ECDSA, elliptic curves and
// Diffie-Hellman are fine, and root CAs have no rules of their own). The
// tests of how rules, uses and certificates are handled use it, so that they
// do not depend on which algorithms the built-in policy has chosen to fail.
func classicalDefault() *Policy {
	p := Default(list.All())
	p.Uses = map[string]map[string]Rule{}
	for name, class := range map[string]string{
		"X25519": Compliant, "X448": Compliant, "P-256": Compliant, "P-384": Compliant,
		"P-521": Compliant, "ECDHE": Compliant, "RSA": Compliant, "RSA-2048": NotPreferred,
		"RSA-3072": Compliant, "RSA-4096": Compliant, "ECDSA": Compliant,
		"Ed25519": Compliant, "Ed448": Compliant, "FFDH-2048": NotPreferred,
		"FFDH-3072": NotPreferred, "DHE": NotPreferred, "AES-128": Compliant,
	} {
		p.Primitives[name] = Rule{Classification: class}
	}
	return p
}

// classicalPolicy reads a policy file's text as if it had "extends_default"
// and the default were classicalDefault.
func classicalPolicy(t *testing.T, text string) *Policy {
	t.Helper()
	changes, err := parse([]byte(text), list.All())
	if err != nil {
		t.Fatal(err)
	}
	p := classicalDefault().with(changes)
	p.Source = "test, extending the classical default"
	return p
}

// noP256CAPolicy phases out P-256 for certificate authorities only.
const noP256CAPolicy = `{
  "name": "Policy without P-256 certificate authorities",
  "extends_default": true,
  "uses": {
    "certificate-authority": {
      "P-256": { "classification": "non-compliant", "reason": "P-256 certificate authority keys are being phased out" }
    }
  }
}`

// TestNoP256CAPolicy checks the "uses" section: P-256 is non-compliant
// only for certificate authorities, and stays compliant-not-preferred for key exchange
// and a server's own key and signatures.
func TestNoP256CAPolicy(t *testing.T) {
	p := classicalPolicy(t, noP256CAPolicy)
	ecdsaP256 := []string{"ECDSA", "P-256"}
	if got := p.ClassifyAs(ProtocolTLS, UseCertificateAuthority, "x", ecdsaP256); got.Classification != NonCompliant ||
		!strings.Contains(got.Reason(), "P-256: P-256 certificate authority keys") {
		t.Errorf("CA key: got %+v, want non-compliant", got)
	}
	for _, use := range []string{UseEndEntity, UseKeyExchange, ""} {
		if got := p.ClassifyAs(ProtocolTLS, use, "x", ecdsaP256); got.Classification == NonCompliant {
			t.Errorf("use %q: got %+v, want P-256 still allowed", use, got)
		}
	}

	// The same TLS report, classified with this policy: a server with a
	// P-256 key and P-256 key exchange, whose intermediate CA has a
	// P-256 key, under a root (from the trust store) with a P-384 key
	// and a SHA-1 signature on itself.
	report := &tlsreport.Report{
		KeyExchange: tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{{Name: "secp256r1 (P-256)", Primitives: []string{"P-256"}}}},
		Certificates: []tlsreport.CertificateReport{{
			Subject: "CN=www.test", Issuer: "CN=Intermediate", SHA256Fingerprint: "leaf",
			PublicKey:          certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"},
			SignatureAlgorithm: "ECDSA-SHA256",
			IssuerKey:          &certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"},
			Chain: []tlsreport.ChainCertReport{
				{
					Subject: "CN=Intermediate", Issuer: "CN=Root", SHA256Fingerprint: "intermediate",
					PublicKey:          certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"},
					SignatureAlgorithm: "ECDSA-SHA384",
					IssuerKey:          &certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 384, Curve: "P-384"},
				},
				{
					Subject: "CN=Root", Issuer: "CN=Root", FromTrustStore: true, SHA256Fingerprint: "root",
					PublicKey:          certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 384, Curve: "P-384"},
					SignatureAlgorithm: "SHA1-RSA",
				},
			},
		}},
	}
	verdicts := judgeTLS(p, report)

	c := report.Certificates[0]
	if verdicts.Of(tlsreport.PartTLS13Group, "secp256r1 (P-256)").Classification == NonCompliant || verdicts.Of(tlsreport.PartEndEntityKey, c.SHA256Fingerprint).Classification == NonCompliant {
		t.Errorf("P-256 key exchange / server key = %q / %q, want allowed",
			verdicts.Of(tlsreport.PartTLS13Group, "secp256r1 (P-256)").Classification, verdicts.Of(tlsreport.PartEndEntityKey, c.SHA256Fingerprint).Classification)
	}
	// The signature on the server certificate is classified as part of
	// the server certificate; the P-256 key that made it is flagged on
	// the intermediate's own certificate instead.
	if verdicts.Of(tlsreport.PartEndEntitySignature, c.SHA256Fingerprint).Classification == NonCompliant {
		t.Errorf("server certificate's signature = %q, want allowed", verdicts.Of(tlsreport.PartEndEntitySignature, c.SHA256Fingerprint).Classification)
	}
	intermediate, root := c.Chain[0], c.Chain[1]
	if verdicts.Of(intermediate.KeyPart(), intermediate.SHA256Fingerprint).Classification != NonCompliant {
		t.Errorf("intermediate CA key = %q, want non-compliant", verdicts.Of(intermediate.KeyPart(), intermediate.SHA256Fingerprint).Classification)
	}
	if verdicts.Of(tlsreport.PartIntermediateSignature, intermediate.SHA256Fingerprint).Classification == NonCompliant || verdicts.Of(root.KeyPart(), root.SHA256Fingerprint).Classification == NonCompliant {
		t.Errorf("P-384 signature / root key = %q / %q, want allowed", verdicts.Of(tlsreport.PartIntermediateSignature, intermediate.SHA256Fingerprint).Classification, verdicts.Of(root.KeyPart(), root.SHA256Fingerprint).Classification)
	}
	if verdicts.Of(tlsreport.PartIntermediateSignature, root.SHA256Fingerprint).Classification != "" {
		t.Errorf("root's SHA-1 signature on itself = %q, want not classified", verdicts.Of(tlsreport.PartIntermediateSignature, root.SHA256Fingerprint).Classification)
	}
	all := strings.Join(verdicts.NonCompliant, "\n")
	if !strings.Contains(all, "ECDSA P-256 in intermediate CA certificate CN=Intermediate") || len(verdicts.NonCompliant) != 1 {
		t.Errorf("non-compliant list:\n%s", all)
	}
}

// TestRootAndIntermediateUses checks the two specific certificate
// authority uses: a rule for one applies to that kind of CA only, a rule
// for "certificate-authority" to both, and the more specific rule wins.
func TestRootAndIntermediateUses(t *testing.T) {
	content := `{"name": "split", "extends_default": true, "uses": {
		"certificate-authority":              {"RSA-2048": {"classification": "non-compliant", "reason": "CA keys of 3072 bits or more"}},
		"certificate-authority-root":         {"RSA-2048": {"classification": "compliant-not-preferred", "reason": "existing roots may run out"}},
		"certificate-authority-intermediate": {"P-256": {"classification": "non-compliant", "reason": "new intermediates must be P-384"}}}}`
	p := classicalPolicy(t, content)

	rsa2048 := certinfo.KeyPrimitives("RSA", 2048, "")
	p256 := certinfo.KeyPrimitives("ECDSA", 256, "P-256")
	tests := []struct {
		use        string
		primitives []string
		want       string
	}{
		{UseCertificateAuthorityRoot, rsa2048, NotPreferred},         // its own rule wins
		{UseCertificateAuthorityIntermediate, rsa2048, NonCompliant}, // the general CA rule
		{UseCertificateAuthority, rsa2048, NonCompliant},             // the general CA rule
		{UseEndEntity, rsa2048, NotPreferred},                        // the built-in rule
		{UseCertificateAuthorityIntermediate, p256, NonCompliant},    // its own rule
		{UseCertificateAuthorityRoot, p256, Compliant},               // the built-in rule
		{UseCertificateAuthority, p256, Compliant},                   // a specific rule does not apply upwards
	}
	for _, test := range tests {
		if got := p.ClassifyAs(ProtocolTLS, test.use, "x", test.primitives); got.Classification != test.want {
			t.Errorf("%s %v = %+v, want %s", test.use, test.primitives, got, test.want)
		}
	}
}

// TestSHA1RootAndIntermediates: a root's own SHA-1 signature is ignored,
// an intermediate it signed with SHA-1 is flagged, and one it signed with
// SHA-256 is not.
func TestSHA1RootAndIntermediates(t *testing.T) {
	root := tlsreport.ChainCertReport{
		Subject: "CN=Root", Issuer: "CN=Root", SHA256Fingerprint: "root",
		PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}, SignatureAlgorithm: "SHA1-RSA",
	}
	intermediate := func(name, signature string) tlsreport.ChainCertReport {
		return tlsreport.ChainCertReport{
			Subject: "CN=" + name, Issuer: "CN=Root", SHA256Fingerprint: name,
			PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}, SignatureAlgorithm: signature,
			IssuerKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096},
		}
	}
	report := &tlsreport.Report{Certificates: []tlsreport.CertificateReport{
		{Subject: "CN=a.test", Issuer: "CN=Old", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048},
			SignatureAlgorithm: "SHA256-RSA", Chain: []tlsreport.ChainCertReport{intermediate("Old", "SHA1-RSA"), root}},
		{Subject: "CN=b.test", Issuer: "CN=New", PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048},
			SignatureAlgorithm: "SHA256-RSA", Chain: []tlsreport.ChainCertReport{intermediate("New", "SHA256-RSA"), root}},
	}}
	verdicts := judgeTLS(classicalDefault(), report)

	if got := verdicts.Of(tlsreport.PartIntermediateSignature, report.Certificates[0].Chain[0].SHA256Fingerprint).Classification; got != NonCompliant {
		t.Errorf("intermediate signed with SHA-1 = %q, want non-compliant", got)
	}
	if got := verdicts.Of(tlsreport.PartIntermediateSignature, report.Certificates[1].Chain[0].SHA256Fingerprint).Classification; got == NonCompliant {
		t.Errorf("intermediate signed with SHA-256 = %q, want allowed", got)
	}
	if got := verdicts.Of(tlsreport.PartIntermediateSignature, report.Certificates[0].Chain[1].SHA256Fingerprint).Classification; got != "" {
		t.Errorf("root's own SHA-1 signature = %q, want not classified", got)
	}
	if len(verdicts.NonCompliant) != 1 || !strings.Contains(verdicts.NonCompliant[0], "RSA with SHA-1 by RSA 4096 bits on intermediate CA certificate CN=Old") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}
}

// TestSSHCertificateAuthorityKey checks that the key that signed an
// OpenSSH host certificate is classified as a certificate authority key.
func TestSSHCertificateAuthorityKey(t *testing.T) {
	p := classicalPolicy(t, noP256CAPolicy)
	report := &sshreport.Report{HostKeys: []sshreport.HostKeyReport{{
		Algorithm: "ECDSA", Bits: 256, Curve: "P-256",
		Certificate: &sshreport.CertificateReport{SigningKeyAlgorithm: "ECDSA", SigningKeyBits: 256, SigningKeyCurve: "P-256", SigningKeySHA256: "SHA256:ca"},
	}}}
	verdicts := p.JudgeServer(&netreport.Server{SSH: report}).Of("ssh")
	key := verdicts.Of(sshreport.PartHostKey, "").Classification
	ca := verdicts.Of(sshreport.PartHostCAKey, "SHA256:ca").Classification
	if key == NonCompliant || ca != NonCompliant {
		t.Errorf("host key / CA key = %q / %q, want allowed / non-compliant", key, ca)
	}
}

// TestSelfSignedServerCertificate checks that a self-signed server
// certificate's signature on itself is not classified, as for a root.
func TestSelfSignedServerCertificate(t *testing.T) {
	report := &tlsreport.Report{Certificates: []tlsreport.CertificateReport{{
		Subject: "CN=self.test", Issuer: "CN=self.test",
		PublicKey:          certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048},
		SignatureAlgorithm: "SHA1-RSA",
	}}}
	verdicts := judgeTLS(classicalDefault(), report)
	if verdicts.Of(tlsreport.PartEndEntitySignature, "").Classification != "" || len(verdicts.NonCompliant) != 0 {
		t.Errorf("signature = %q, non-compliant = %v; want neither", verdicts.Of(tlsreport.PartEndEntitySignature, "").Classification, verdicts.NonCompliant)
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	tests := map[string]string{
		"missing name":       `{"primitives": {}}`,
		"bad classification": `{"name": "x", "primitives": {"P-256": {"classification": "forbidden"}}}`,
		"misspelt field":     `{"name": "x", "primitivs": {}}`,
		"unknown protocol":   `{"name": "x", "algorithms": {"smtp": {}}}`,
		"unknown use":        `{"name": "x", "uses": {"ca": {"P-256": {"classification": "non-compliant"}}}}`,
		"bad use rule":       `{"name": "x", "uses": {"key-exchange": {"P-256": {"classification": "no"}}}}`,
		"not JSON":           `name = x`,
	}
	for name, content := range tests {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, list.All()); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestApplyIKE(t *testing.T) {
	report := &ikereport.Report{
		IKEv1:         "IKEv1 is enabled: the server answered in IKEv1",
		IKEv1Detected: true,
		Encryption: []ikereport.AlgorithmReport{
			{Name: "AES-GCM-16 (256-bit key)", Primitives: []string{"AES-256", "GCM"}},
			{Name: "3DES", Primitives: []string{"3DES"}},
		},
		KeyExchange:     []ikereport.AlgorithmReport{{Name: "MODP-1024", Primitives: []string{"FFDH-1024"}}},
		SignatureHashes: []ikereport.AlgorithmReport{{Name: "unknown hash 99"}},
	}
	verdicts := Default(list.All()).JudgeServer(&netreport.Server{IKE: report}).Of("ike")

	if verdicts.Of(ikereport.PartEncryption, "AES-GCM-16 (256-bit key)").Classification != Compliant || verdicts.Of(ikereport.PartEncryption, "3DES").Classification != NonCompliant {
		t.Errorf("encryption classifications: %+v", verdicts.Items)
	}
	all := strings.Join(verdicts.NonCompliant, "\n")
	for _, want := range []string{"IKE version: IKEv1", "Encryption: 3DES", "Key exchange: MODP-1024"} {
		if !strings.Contains(all, want) {
			t.Errorf("non-compliant list is missing %q:\n%s", want, all)
		}
	}
	if len(verdicts.NotCovered) != 1 || !strings.Contains(verdicts.NotCovered[0], "unknown hash 99") {
		t.Errorf("not covered = %v, want the unknown hash", verdicts.NotCovered)
	}
}

func TestApplyTLSCertificates(t *testing.T) {
	report := &tlsreport.Report{
		Certificates: []tlsreport.CertificateReport{{
			Subject:            "CN=old.test",
			PublicKey:          certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024},
			SignatureAlgorithm: "SHA1-RSA",
			Chain: []tlsreport.ChainCertReport{{
				// A self-signed root using SHA-1: its own signature is
				// not checked by clients, so it must not be flagged.
				Subject: "CN=Root", Issuer: "CN=Root",
				PublicKey:          certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096},
				SignatureAlgorithm: "SHA1-RSA",
			}},
		}},
	}
	verdicts := judgeTLS(classicalDefault(), report)

	c := report.Certificates[0]
	key := func(part string) string { return verdicts.Of(part, c.SHA256Fingerprint).Classification }
	if key(tlsreport.PartEndEntityKey) != NonCompliant || key(tlsreport.PartEndEntitySignature) != NonCompliant {
		t.Errorf("leaf key/signature = %q/%q, want non-compliant", key(tlsreport.PartEndEntityKey), key(tlsreport.PartEndEntitySignature))
	}
	root := c.Chain[0]
	rootKey := verdicts.Of(root.KeyPart(), root.SHA256Fingerprint).Classification
	rootSignature := verdicts.Of(tlsreport.PartIntermediateSignature, root.SHA256Fingerprint).Classification
	if rootKey != Compliant || rootSignature != "" {
		t.Errorf("root key/signature = %q/%q, want compliant / not classified", rootKey, rootSignature)
	}
	if len(verdicts.NonCompliant) != 2 {
		t.Errorf("non-compliant = %v, want 2 entries", verdicts.NonCompliant)
	}
}

// TestUnknownPolicyProtocol checks that a typo in a protocol name under
// "algorithms" is caught.
func TestUnknownPolicyProtocol(t *testing.T) {
	_, err := parse([]byte(`{"name": "x", "primitives": {}, "algorithms": {"ppt": {}}}`), list.All())
	if err == nil || !strings.Contains(err.Error(), "pptp") {
		t.Errorf("error = %v, want one listing the allowed protocols", err)
	}
}

func TestApplyTLSClient(t *testing.T) {
	report := &tlsreport.ClientReport{
		ProtocolVersions:            []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true, Primitives: []string{"TLS-1.3"}}, {Version: "SSL 3.0", Supported: true, Primitives: []string{"SSL-3.0"}}},
		CipherSuites:                []tlsreport.CipherSuiteReport{{Name: "TLS_RSA_WITH_RC4_128_MD5", Primitives: []string{"RSA-key-transport", "RSA", "RC4", "HMAC-MD5"}}},
		Groups:                      []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: "unknown (0x9999)"}},
		SignatureSchemes:            []tlsreport.SchemeReport{{Name: "ed25519", Primitives: []string{"Ed25519"}}},
		CertificateSignatureSchemes: []tlsreport.SchemeReport{{Name: "rsa_pkcs1_sha1 (legacy)", Primitives: []string{"RSA", "PKCS1-v1.5", "SHA-1"}}},
	}
	verdicts := judgeClient(classicalDefault(), &netreport.Client{TLS: report}, "tls")
	class := func(part, item string) string { return verdicts.Of(part, item).Classification }

	if class(tlsreport.PartVersion, "TLS 1.3") != Compliant || class(tlsreport.PartVersion, "SSL 3.0") != NonCompliant {
		t.Errorf("versions: %+v", verdicts.Items)
	}
	if class(tlsreport.PartGroup, "X25519MLKEM768") != Compliant || class(tlsreport.PartGroup, "unknown (0x9999)") != NotCovered {
		t.Errorf("groups: %+v", verdicts.Items)
	}
	if class(tlsreport.PartSignatureScheme, "ed25519") != Compliant || class(tlsreport.PartCertificateSignatureScheme, "rsa_pkcs1_sha1 (legacy)") != NonCompliant {
		t.Errorf("schemes: %+v", verdicts.Items)
	}
	findings := strings.Join(verdicts.NonCompliant, "\n")
	for _, want := range []string{"Protocol version: SSL 3.0", "Cipher suite: TLS_RSA_WITH_RC4_128_MD5", "Certificate signature scheme: rsa_pkcs1_sha1"} {
		if !strings.Contains(findings, want) {
			t.Errorf("non-compliant findings lack %q: %v", want, verdicts.NonCompliant)
		}
	}
	if len(verdicts.NotCovered) != 1 || !strings.Contains(verdicts.NotCovered[0], "unknown (0x9999)") {
		t.Errorf("not covered = %v", verdicts.NotCovered)
	}
}

// TestApplySSHSymmetric: an SSH server's ciphers and MACs are rated, and
// their findings are "Encryption" and "Integrity", as for IKE.
func TestApplySSHSymmetric(t *testing.T) {
	report := &sshreport.Report{
		Encryption: []sshreport.AlgorithmReport{
			{Name: "aes256-gcm@openssh.com", Primitives: []string{"AES-256", "GCM"}},
			{Name: "3des-cbc", Primitives: []string{"3DES", "CBC"}},
		},
		MAC: []sshreport.AlgorithmReport{
			{Name: "hmac-sha2-256-etm@openssh.com", Primitives: []string{"HMAC-SHA-256"}},
			{Name: "umac-64@openssh.com", Primitives: []string{"UMAC-64"}},
			{Name: "hmac-md5", Primitives: []string{"HMAC-MD5"}},
		},
		Compression: []sshreport.AlgorithmReport{{Name: "zlib@openssh.com"}},
	}
	verdicts := Default(list.All()).JudgeServer(&netreport.Server{SSH: report}).Of("ssh")
	cipher := func(i int) string {
		return verdicts.Of(sshreport.PartEncryption, report.Encryption[i].Name).Classification
	}
	mac := func(i int) string { return verdicts.Of(sshreport.PartMAC, report.MAC[i].Name).Classification }
	if cipher(0) != Compliant || cipher(1) != NonCompliant {
		t.Errorf("ciphers: %+v", verdicts.Items)
	}
	if mac(0) != Compliant || mac(1) != NotPreferred || mac(2) != NonCompliant {
		t.Errorf("MACs: %+v", verdicts.Items)
	}
	if len(verdicts.Items) != 5 || len(verdicts.NotCovered) != 0 {
		t.Errorf("compression should not be rated: %+v, not covered %v", report.Compression, verdicts.NotCovered)
	}
	findings := strings.Join(verdicts.NonCompliant, "\n")
	if !strings.Contains(findings, "Encryption: 3des-cbc") || !strings.Contains(findings, "Integrity: hmac-md5") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}
}

func TestApplySSHClient(t *testing.T) {
	report := &sshreport.ClientReport{
		KeyExchange:       []sshreport.AlgorithmReport{{Name: "diffie-hellman-group1-sha1", Primitives: []string{"FFDH-1024", "SHA-1"}}},
		HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}},
	}
	verdicts := judgeClient(classicalDefault(), &netreport.Client{SSH: report}, "ssh")
	if verdicts.Of(sshreport.PartKeyExchange, "diffie-hellman-group1-sha1").Classification != NonCompliant ||
		verdicts.Of(sshreport.PartHostKeyAlgorithm, "ssh-ed25519").Classification != Compliant {
		t.Errorf("classifications: %+v", verdicts.Items)
	}
	if len(verdicts.NonCompliant) != 1 || !strings.HasPrefix(verdicts.NonCompliant[0], "Key exchange: diffie-hellman-group1-sha1") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}
}

func TestApplyIKEClient(t *testing.T) {
	report := &ikereport.ClientReport{
		Version: "IKEv2",
		Proposals: []ikereport.ClientProposal{{
			Encryption:  []ikereport.AlgorithmReport{{Name: "3DES", Primitives: []string{"3DES"}}},
			PRF:         []ikereport.AlgorithmReport{{Name: "HMAC-SHA2-256", Primitives: []string{"HMAC-SHA-256"}}},
			KeyExchange: []ikereport.AlgorithmReport{{Name: "Curve25519", Primitives: []string{"X25519"}}},
			AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Round: 1, Algorithms: []ikereport.AlgorithmReport{
				{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}},
			}}},
		}},
		SignatureHashes: []ikereport.AlgorithmReport{{Name: "SHA-1", Primitives: []string{"SHA-1"}}},
	}
	verdicts := judgeClient(Default(list.All()), &netreport.Client{IKE: report}, "ike")
	class := func(part, name string) string {
		return verdicts.Of(part, ikereport.ProposalItem(report.Proposals[0].Number, name)).Classification
	}
	if class(ikereport.PartProposalEncryption, "3DES") != NonCompliant || class(ikereport.PartProposalKeyExchange, "Curve25519") != Compliant ||
		class(ikereport.PartProposalAdditionalKeyExchange, "ML-KEM-768") == "" {
		t.Errorf("proposal: %+v", verdicts.Items)
	}
	if !strings.Contains(strings.Join(verdicts.NonCompliant, "\n"), "Encryption: 3DES") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}

	v1 := &ikereport.ClientReport{Version: "IKEv1", IKEv1Mode: "Aggressive Mode"}
	old := judgeClient(Default(list.All()), &netreport.Client{IKE: v1}, "ike")
	if old.Of(ikereport.PartIKEv1, ikereport.IKEv1Item).Classification != NonCompliant || len(old.NonCompliant) != 1 || !strings.Contains(old.NonCompliant[0], "IKEv1 (Aggressive Mode)") {
		t.Errorf("IKEv1: %+v, %v", old.Items, old.NonCompliant)
	}
}

// TestLooseNamesAreDistinct checks that no two primitives clavesight reports
// have the same loose spelling, since policy files may spell names loosely
// (see spellPrimitivesProperly) and two such names could not be told apart.
func TestLooseNamesAreDistinct(t *testing.T) {
	seen := map[string]string{}
	for name := range Default(list.All()).Primitives {
		if other, clash := seen[looseName(name)]; clash {
			t.Errorf("%q and %q are the same when spelt loosely", other, name)
		}
		seen[looseName(name)] = name
	}
}

// TestLoadAcceptsLooseNames checks that loosely spelt primitives apply, and
// that two spellings of one primitive are refused.
func TestLoadAcceptsLooseNames(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p, err := Load(write(`{"name": "loose", "extends_default": true,
		"primitives": {"p256": {"classification": "non-compliant", "reason": "r"}},
		"uses": {"certificate-authority": {"rsa_2048": {"classification": "non-compliant", "reason": "r"}}}}`), list.All())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", p.Warnings)
	}
	if p.Primitives["P-256"].Classification != NonCompliant {
		t.Errorf("P-256 is %q, want non-compliant", p.Primitives["P-256"].Classification)
	}
	if p.Uses["certificate-authority"]["RSA-2048"].Classification != NonCompliant {
		t.Errorf("the RSA-2048 use rule was not applied: %v", p.Uses)
	}

	_, err = Load(write(`{"name": "twice", "primitives": {
		"P-256": {"classification": "non-compliant"}, "p256": {"classification": "compliant-not-preferred"}}}`), list.All())
	if err == nil || !strings.Contains(err.Error(), `"P-256" and "p256"`) {
		t.Errorf("want an error naming both spellings, got %v", err)
	}
}

// TestLoadWarnsAboutUnknownPrimitives checks that a misspelt primitive in a
// policy file is reported, with a suggestion when one is close, and that
// correct names (including those in the example policies) give no warning.
func TestLoadWarnsAboutUnknownPrimitives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	content := `{"name": "typos", "extends_default": true,
		"primitives": {
			"P-257":   {"classification": "non-compliant", "reason": "typo"},
			"SHA-256": {"classification": "compliant-not-preferred", "reason": "correct"},
			"Quantum-Magic": {"classification": "compliant", "reason": "no such thing"}},
		"uses": {"certificate-authority": {"rsa_2049": {"classification": "non-compliant", "reason": "typo"}}}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path, list.All())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(p.Warnings, "\n")
	if len(p.Warnings) != 3 {
		t.Errorf("want 3 warnings, got %d:\n%s", len(p.Warnings), all)
	}
	for _, want := range []string{
		`"P-257" under "primitives" is not one Clavesight reports, so that rule never applies`,
		`"Quantum-Magic" under "primitives" is not one Clavesight reports, so that rule never applies`,
		`"rsa_2049" under "uses", "certificate-authority" is not one Clavesight reports, so that rule never applies`,
		"policy file " + path + ": ",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings do not contain %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "SHA-256") {
		t.Errorf("a correct name was warned about:\n%s", all)
	}

	// Any example policies shipped with the program must load cleanly.
	examples, _ := filepath.Glob(filepath.Join("..", "policies", "*.json"))
	for _, example := range examples {
		p, err := Load(example, list.All())
		if err != nil {
			t.Errorf("%s: %v", example, err)
		} else if len(p.Warnings) > 0 {
			t.Errorf("%s gives warnings: %v", example, p.Warnings)
		}
	}
}

// TestAliasesAreSound checks the table of other names: each points at a name
// clavesight reports, and none is just another spelling of a reported name
// (that needs no alias, and would hide a collision).
func TestAliasesAreSound(t *testing.T) {
	known := Default(list.All()).Primitives
	loose := map[string]bool{}
	for name := range known {
		loose[looseName(name)] = true
	}
	for alias, target := range primitiveAliases {
		if _, found := known[target]; !found {
			t.Errorf("alias %q points at %q, which clavesight does not report", alias, target)
		}
		if loose[alias] {
			t.Errorf("alias %q is the loose form of a reported name", alias)
		}
		if alias != looseName(alias) {
			t.Errorf("alias %q is not written in loose form (%q)", alias, looseName(alias))
		}
	}
	for name, final := range preStandardNames {
		if _, found := known[final]; !found || loose[name] {
			t.Errorf("pre-standard name %q -> %q is wrong", name, final)
		}
	}
}

// TestLoadAcceptsAliases: other names for a primitive apply, two names for
// one are refused, and a pre-standard name is warned about with a hint.
func TestLoadAcceptsAliases(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p, err := Load(write(`{"name": "aliases", "extends_default": true,
		"primitives": {"secp256r1": {"classification": "non-compliant", "reason": "r"},
			"FFDHE2048": {"classification": "non-compliant", "reason": "r"},
			"TDES": {"classification": "non-compliant", "reason": "r"}}}`), list.All())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", p.Warnings)
	}
	for _, name := range []string{"P-256", "FFDH-2048", "3DES"} {
		if p.Primitives[name].Classification != NonCompliant {
			t.Errorf("%s is %q, want non-compliant", name, p.Primitives[name].Classification)
		}
	}

	_, err = Load(write(`{"name": "twice", "primitives": {
		"P-256": {"classification": "non-compliant"}, "prime256v1": {"classification": "compliant-not-preferred"}}}`), list.All())
	if err == nil || !strings.Contains(err.Error(), `"P-256" and "prime256v1"`) {
		t.Errorf("want an error naming both names, got %v", err)
	}

	p, err = Load(write(`{"name": "kyber", "extends_default": true,
		"primitives": {"Kyber768": {"classification": "compliant", "reason": "r"}}}`), list.All())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "use ML-KEM-768 for the standard") {
		t.Errorf("want a hint about Kyber, got %v", p.Warnings)
	}

	p, err = Load(write(`{"name": "sphincs", "extends_default": true,
		"primitives": {"SPHINCS+-SHA2-128s": {"classification": "compliant", "reason": "r"}}}`), list.All())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "SPHINCS+ is the pre-standard version of SLH-DSA") {
		t.Errorf("want a hint about SPHINCS+, got %v", p.Warnings)
	}
}

// TestSLHDSA: the twelve SLH-DSA parameter sets are post-quantum keys and
// certificate signatures, graded like ML-DSA (the lowest level
// compliant-not-preferred), and never taken for classic DSA.
func TestSLHDSA(t *testing.T) {
	p := Default(list.All())
	for name, want := range map[string]string{
		"SLH-DSA-SHA2-128s": NotPreferred, "SLH-DSA-SHAKE-128f": NotPreferred,
		"SLH-DSA-SHA2-192f": Compliant, "SLH-DSA-SHAKE-256s": Compliant,
	} {
		key := p.ClassifyAs(ProtocolTLS, UseEndEntity, name, certinfo.KeyPrimitives(name, 0, ""))
		signature := p.ClassifyAs(ProtocolTLS, UseEndEntity, name, certinfo.CertificateSignaturePrimitives(name))
		if key.Classification != want || signature.Classification != want {
			t.Errorf("%s: key %+v, signature %+v; want %s", name, key, signature, want)
		}
		if primitives := certinfo.CertificateSignaturePrimitives(name); len(primitives) != 1 || primitives[0] != name {
			t.Errorf("%s: signature primitives %v", name, primitives)
		}
		if certinfo.SignatureName(name) != name {
			t.Errorf("%s: named %q", name, certinfo.SignatureName(name))
		}
	}
}

// TestAlgorithmNamesAreDistinct: two names a protocol reports must not be the
// same when spelt loosely, or a policy file's name could not be matched to
// one of them (see spellAlgorithmsProperly).
func TestAlgorithmNamesAreDistinct(t *testing.T) {
	for _, protocol := range policyProtocols(list.All()) {
		seen := map[string]string{}
		for _, name := range knownAlgorithmNames(protocol, list.All()) {
			if other, clash := seen[looseName(name)]; clash && other != name {
				t.Errorf("%s: %q and %q are the same when spelt loosely", protocol, other, name)
			}
			seen[looseName(name)] = name
		}
	}
	if len(knownAlgorithmNames(ProtocolTLS, list.All())) < 100 || len(knownAlgorithmNames(ProtocolSSH, list.All())) < 20 {
		t.Error("the lists of known names look too short")
	}
}

// TestLoadChecksAlgorithmNames: a loosely spelt algorithm name is accepted, a
// near miss gets a suggestion, an unknown name that is not close is left
// alone (a policy may name an algorithm clavesight has never seen), and two
// spellings of one algorithm are refused.
func TestLoadChecksAlgorithmNames(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p, err := Load(write(`{"name": "names", "extends_default": true, "algorithms": {
		"tls": {
			"tls_aes_128_gcm_sha256":       {"classification": "non-compliant", "reason": "loose"},
			"TLS_AES_128_GCM_SHA25":        {"classification": "non-compliant", "reason": "typo"},
			"A_Suite_Nobody_Has_Heard_Of":  {"classification": "non-compliant", "reason": "deliberate"}},
		"ssh": {"mlkem768x25519-sha256": {"classification": "compliant", "reason": "exact"}},
		"host": {"Whatever": {"classification": "compliant-not-preferred", "reason": "not checked"}}}}`), list.All())
	if err != nil {
		t.Fatal(err)
	}
	if p.Algorithms["tls"]["TLS_AES_128_GCM_SHA256"].Classification != NonCompliant {
		t.Errorf("the loose name was not renamed: %v", p.Algorithms["tls"])
	}
	all := strings.Join(p.Warnings, "\n")
	if len(p.Warnings) != 1 || !strings.Contains(all, `"TLS_AES_128_GCM_SHA25"`) || !strings.Contains(all, `did you mean "TLS_AES_128_GCM_SHA256"?`) {
		t.Errorf("want one warning with a suggestion, got:\n%s", all)
	}

	_, err = Load(write(`{"name": "twice", "algorithms": {"tls": {
		"TLS_AES_128_GCM_SHA256": {"classification": "non-compliant"}, "tls-aes-128-gcm-sha256": {"classification": "compliant-not-preferred"}}}}`), list.All())
	if err == nil || !strings.Contains(err.Error(), "same algorithm") {
		t.Errorf("want an error for two spellings, got %v", err)
	}
}

// Findings for a DTLS report say "DTLS", for a TLS report "TLS".
func TestApplyTLSFindingsNameDTLS(t *testing.T) {
	for _, tc := range []struct{ version, want string }{{"DTLS 1.2", "DTLS 1.2 signature scheme: "}, {"TLS 1.2", "TLS 1.2 signature scheme: "}} {
		report := &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{{Version: tc.version, Supported: true}},
			SignatureSchemes: tlsreport.SignatureReport{TLS12: []tlsreport.SchemeReport{
				{ID: "0x0303", Name: "ecdsa_sha224 (legacy)", Primitives: []string{"ECDSA", "SHA-224"}}}},
		}
		verdicts := judgeTLS(Default(list.All()), report)
		if len(verdicts.NonCompliant) != 1 || !strings.HasPrefix(verdicts.NonCompliant[0], tc.want) {
			t.Errorf("%s: %v", tc.version, verdicts.NonCompliant)
		}
	}
}

// TestDefaultPolicyIsPostQuantum checks what the built-in policy is for:
// finding what a quantum computer will break. Classical public-key
// cryptography is non-compliant, a hybrid with ML-KEM is not, and the key
// of a root CA is allowed because users cannot replace it.
func TestDefaultPolicyIsPostQuantum(t *testing.T) {
	p := Default(list.All())
	classify := func(use string, primitives ...string) string {
		return p.ClassifyAs(ProtocolTLS, use, "x", primitives).Classification
	}

	// Classical algorithms fail, whatever their size.
	for _, primitives := range [][]string{
		{"X25519"}, {"P-256"}, {"ECDHE"}, {"FFDH-3072"},
		{"ECDSA", "P-256", "SHA-256"}, {"RSA", "RSA-4096"}, {"Ed25519"},
	} {
		if got := classify(UseKeyExchange, primitives...); got != NonCompliant {
			t.Errorf("%v as key exchange = %q, want non-compliant", primitives, got)
		}
		if got := classify(UseEndEntity, primitives...); got != NonCompliant {
			t.Errorf("%v as an end-entity key = %q, want non-compliant", primitives, got)
		}
	}

	// A hybrid passes: the classical half does not count against it.
	for _, primitives := range [][]string{
		{"X25519", "ML-KEM-768"}, {"P-256", "ML-KEM-768"}, {"P-384", "ML-KEM-1024"},
		{"X25519", "sntrup761"},
	} {
		if got := classify(UseKeyExchange, primitives...); got != Compliant && got != NotPreferred {
			t.Errorf("hybrid %v = %q, want it to pass", primitives, got)
		}
	}
	// ... but a weak classical half still counts, and so does the
	// obsolete Kyber draft, and a hybrid outside key exchange is not excused.
	if got := classify(UseKeyExchange, "P-224", "ML-KEM-768"); got != NonCompliant {
		t.Errorf("P-224 hybrid = %q, want non-compliant", got)
	}
	if got := classify(UseKeyExchange, "X25519", "Kyber-draft"); got != NonCompliant {
		t.Errorf("Kyber-draft hybrid = %q, want non-compliant", got)
	}
	if got := classify(UseEndEntity, "X25519", "ML-KEM-768"); got != NonCompliant {
		t.Errorf("X25519 + ML-KEM-768 as an end-entity key = %q, want non-compliant", got)
	}

	// TLS 1.2 and DTLS 1.2 cannot carry ML-KEM, so they fail; 1.3 passes.
	for _, version := range []string{"TLS-1.2", "DTLS-1.2"} {
		if got := p.Classify(ProtocolTLS, version, []string{version}); got.Classification != NonCompliant {
			t.Errorf("%s = %q, want non-compliant", version, got.Classification)
		}
	}
	for _, version := range []string{"TLS-1.3", "DTLS-1.3"} {
		if got := p.Classify(ProtocolTLS, version, []string{version}); got.Classification != Compliant {
			t.Errorf("%s = %q, want compliant", version, got.Classification)
		}
	}

	// Post-quantum algorithms pass.
	for _, primitives := range [][]string{{"ML-KEM-768"}, {"ML-DSA-65"}} {
		if got := classify(UseEndEntity, primitives...); got == NonCompliant {
			t.Errorf("%v = %q, want it to pass", primitives, got)
		}
	}

	// A root CA's key is quantum-vulnerable like any other, with a reason of
	// its own, so that the summary lists root CA keys apart from the keys
	// you can replace yourself.
	if got := classify(UseCertificateAuthorityRoot, "ECDSA", "P-384"); got != NonCompliant {
		t.Errorf("root CA key = %q, want non-compliant", got)
	}
	root := p.ClassifyAs(ProtocolTLS, UseCertificateAuthorityRoot, "root", []string{"ECDSA", "P-384"})
	if want := judgement.RootKeyReason; !strings.HasSuffix(root.Reason(), want) {
		t.Errorf("root CA key reason = %q, want it to end %q", root.Reason(), want)
	}
	if got := classify(UseCertificateAuthorityIntermediate, "ECDSA", "P-384"); got != NonCompliant {
		t.Errorf("intermediate CA key = %q, want non-compliant", got)
	}
	// ... unless it is too small to be trusted at all.
	if got := classify(UseCertificateAuthorityRoot, "RSA", "RSA-1024"); got != NonCompliant {
		t.Errorf("1024-bit root CA key = %q, want non-compliant", got)
	}
}

// TestFindingsWithOneReasonAreGrouped: cipher suites of one version that
// share a reason are summarised as one line, even when their classical
// parts differ (ECDHE, RSA and DHE, RSA); a different reason gets its own
// line. The lines are in the scanner's best-first order (tlsscan's
// offerRank puts authenticated encryption before forward secrecy), not
// the order the suites were found in.
func TestFindingsWithOneReasonAreGrouped(t *testing.T) {
	suite := func(name string, primitives ...string) tlsreport.CipherSuiteReport {
		return tlsreport.CipherSuiteReport{Name: name, Primitives: primitives}
	}
	report := &tlsreport.Report{CipherSuites: []tlsreport.CipherSuiteListing{{Version: "TLS 1.2", Suites: []tlsreport.CipherSuiteReport{
		suite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE", "RSA", "AES-256", "CBC", "HMAC-SHA-1"),
		suite("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE", "RSA", "AES-256", "CBC", "HMAC-SHA-1"),
		suite("TLS_RSA_WITH_AES_256_GCM_SHA384", "RSA-key-transport", "RSA", "AES-256", "GCM", "SHA-384"),
		suite("TLS_RSA_WITH_AES_256_CCM", "RSA-key-transport", "RSA", "AES-256", "CCM", "SHA-256"),
	}}}}
	verdicts := judgeTLS(Default(list.All()), report)

	want := []string{
		"2 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_256_CCM (RSA-key-transport: no forward secrecy; quantum-vulnerable)",
		"2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA (quantum-vulnerable; HMAC-SHA-1: deprecated)",
	}
	if !slices.Equal(verdicts.NonCompliant, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(verdicts.NonCompliant, "\n"), strings.Join(want, "\n"))
	}
}

// TestCompliantFindingsAreGrouped: the good findings are summarised like
// the non-compliant ones, the compliant ones first, each line saying
// which verdict it is and, for the compliant-not-preferred ones, why.
func TestCompliantFindingsAreGrouped(t *testing.T) {
	suite := func(name string, primitives ...string) tlsreport.CipherSuiteReport {
		return tlsreport.CipherSuiteReport{Name: name, Primitives: primitives}
	}
	report := &tlsreport.Report{CipherSuites: []tlsreport.CipherSuiteListing{{Version: "TLS 1.3", Suites: []tlsreport.CipherSuiteReport{
		suite("TLS_AES_128_GCM_SHA256", "AES-128", "GCM", "SHA-256"),
		suite("TLS_AES_256_GCM_SHA384", "AES-256", "GCM", "SHA-384"),
		suite("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "SHA-256"),
	}}}}
	verdicts := judgeTLS(Default(list.All()), report)

	want := []string{
		"2 TLS 1.3 cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (compliant)",
		"TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (compliant-not-preferred; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred)",
	}
	if !slices.Equal(verdicts.Compliant, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(verdicts.Compliant, "\n"), strings.Join(want, "\n"))
	}
	if len(verdicts.NonCompliant) != 0 {
		t.Errorf("nothing should be non-compliant: %v", verdicts.NonCompliant)
	}
}

// TestQuantumOnlyFindingsAreGrouped: findings that are non-compliant only
// because of classical public-key cryptography are summarised as one line
// per category, while a finding with another reason (a small key) and a lone
// finding stay on their own, and each group in the report keeps its verdict.
func TestQuantumOnlyFindingsAreGrouped(t *testing.T) {
	// The server puts a classical group first, so none is only a fallback.
	report := &tlsreport.Report{KeyExchange: tlsreport.KeyExchangeReport{
		TLS13GroupsPreference: tlsreport.PreferenceServer,
		TLS13Groups: []tlsreport.GroupReport{
			{Name: "x25519", Primitives: []string{"X25519"}},
			{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}},
			{Name: "secp256r1 (P-256)", Primitives: []string{"P-256"}},
			{Name: "ffdhe1024", Primitives: []string{"FFDH-1024"}},
		},
		LegacyDHEGroups: []tlsreport.DHEGroupReport{{Bits: 2048, Primitives: []string{"FFDH-2048"}}},
	}}
	verdicts := judgeTLS(Default(list.All()), report)

	class := func(i int) string {
		return verdicts.Of(tlsreport.PartTLS13Group, report.KeyExchange.TLS13Groups[i].Name).Classification
	}
	if class(1) == NonCompliant || class(0) != NonCompliant || class(2) != NonCompliant {
		t.Errorf("each group keeps its own verdict: %+v", verdicts.Items)
	}
	all := strings.Join(verdicts.NonCompliant, "\n")
	want := "2 TLS 1.3 key exchange groups: x25519, secp256r1 (P-256) (quantum-vulnerable)"
	if !strings.Contains(all, want) {
		t.Errorf("no grouped line %q in:\n%s", want, all)
	}
	if strings.Contains(all, "X25519MLKEM768") {
		t.Errorf("the hybrid group is listed:\n%s", all)
	}
	if !strings.Contains(all, "TLS 1.3 key exchange group: ffdhe1024 (FFDH-1024: Diffie-Hellman group too small)") {
		t.Errorf("a weak group must stay on its own line:\n%s", all)
	}
	if !strings.Contains(all, "TLS 1.2 DHE group: 2048-bit prime (FFDH-2048") {
		t.Errorf("a lone quantum-only finding keeps its own reason:\n%s", all)
	}
}

// quantumPrimitives lists the primitives that are broken by a quantum
// computer (Shor's algorithm) and for no other reason: classical public-key
// cryptography of a size that is otherwise sound. A small key (RSA-1024,
// FFDH-1024) is not here, because it is weak without a quantum computer too.
var quantumPrimitives = map[string]bool{
	"RSA": true, "RSA-2048": true, "RSA-3072": true, "RSA-4096": true,
	"ECDSA": true, "Ed25519": true, "Ed448": true,
	"X25519": true, "X448": true, "P-256": true, "P-384": true, "P-521": true,
	"secp256k1": true, "brainpoolP256r1": true, "brainpoolP384r1": true, "brainpoolP512r1": true,
	"ECDHE": true, "DHE": true, "FFDH-2048": true, "FFDH-3072": true, "FFDH-4096": true,
	"FFDH-6144": true, "FFDH-8192": true, "FFDH-server-chosen": true,
}

// TestQuantumReasonsAreAlike: every classical public-key primitive is given
// the same reason, the one used for a group of findings, so that a finding
// reads the same whether it is the key exchange, a curve, a key size or a
// signature; and an algorithm with several of them says it once.
func TestQuantumReasonsAreAlike(t *testing.T) {
	p := Default(list.All())
	for name := range quantumPrimitives {
		rule, found := p.Primitives[name]
		if !found || rule.Classification != NonCompliant || rule.Reason != QuantumReason {
			t.Errorf("%s = %+v, want non-compliant with the standard reason", name, rule)
		}
	}
	got := p.Classify(ProtocolTLS, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", []string{"ECDHE", "RSA", "AES-128", "GCM", "SHA-256"})
	want := "ECDHE, RSA: " + QuantumReason
	if got.Classification != NonCompliant || got.Reason() != want {
		t.Errorf("cipher suite = %+v, want reason %q", got, want)
	}
}

// TestClassicalGroupPreferredToPostQuantum: a server that enforces its own
// order and ranks a classical group above a post-quantum one it also accepts
// gets a finding; one that ranks the post-quantum group first, one that
// follows the client's order, and one with no post-quantum group do not.
func TestClassicalGroupPreferredToPostQuantum(t *testing.T) {
	classical := tlsreport.GroupReport{Name: "x25519", Type: "elliptic curve", Primitives: []string{"X25519"}}
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
	finding := func(preference string, groups ...tlsreport.GroupReport) bool {
		report := &tlsreport.Report{KeyExchange: tlsreport.KeyExchangeReport{TLS13Groups: groups, TLS13GroupsPreference: preference}}
		verdicts := judgeTLS(Default(list.All()), report)
		return strings.Contains(strings.Join(verdicts.NonCompliant, "\n"), "key exchange preference: x25519 is preferred to X25519MLKEM768")
	}
	if !finding(tlsreport.PreferenceServer, classical, hybrid) {
		t.Error("a server that prefers x25519 to the hybrid group got no finding")
	}
	if finding(tlsreport.PreferenceServer, hybrid, classical) {
		t.Error("a server that prefers the hybrid group got a finding")
	}
	if finding(tlsreport.PreferenceClient, classical, hybrid) {
		t.Error("a server that follows the client's order got a finding")
	}
	if finding(tlsreport.PreferenceServer, classical, tlsreport.GroupReport{Name: "x448", Primitives: []string{"X448"}}) {
		t.Error("a server with no post-quantum group got a finding")
	}
}

// TestVersionReasonDoesNotRepeatItsName checks that a protocol version's
// reason does not start with the version's own name: "TLS 1.2 (TLS-1.2: ...)"
// would say it twice.
func TestVersionReasonDoesNotRepeatItsName(t *testing.T) {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{
		{Version: "TLS 1.2", Supported: true, Primitives: []string{"TLS-1.2"}},
	}}
	verdicts := judgeTLS(Default(list.All()), report)

	if got := verdicts.Of(tlsreport.PartVersion, "TLS 1.2").Reason(); got != "no post-quantum key exchange" {
		t.Errorf("reason = %q, want %q", got, "no post-quantum key exchange")
	}
	if len(verdicts.NonCompliant) != 1 || !strings.Contains(verdicts.NonCompliant[0], "TLS 1.2 (no post-quantum key exchange)") {
		t.Errorf("non-compliant = %q", verdicts.NonCompliant)
	}
}

// TestPluralCategory: a category reads correctly after a number, with
// abbreviations keeping their capitals and the irregular plurals right.
func TestPluralCategory(t *testing.T) {
	for category, want := range map[string]string{
		"Key exchange":               "key exchanges",
		"TLS 1.3 key exchange group": "TLS 1.3 key exchange groups",
		"PRF":                        "PRFs",
		"IKE version":                "IKE versions",
		"Integrity":                  "integrity algorithms",
		"Encryption":                 "encryption algorithms",
		"Signature hash":             "signature hashes",
	} {
		if got := pluralCategory(category); got != want {
			t.Errorf("pluralCategory(%q) = %q, want %q", category, got, want)
		}
	}
}

// TestClientFindingsAreBestFirst: a client report's findings do not follow
// the client's own order of preference (strongSwan offers AES-CCM-8 before
// AES-CCM-12, and its PRFs before its encryption in a later proposal), but
// the scanner's best-first order, each kind of thing together.
func TestClientFindingsAreBestFirst(t *testing.T) {
	algorithm := func(name string, primitives ...string) ikereport.AlgorithmReport {
		return ikereport.AlgorithmReport{Name: name, Primitives: primitives}
	}
	report := &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{
		{
			Encryption: []ikereport.AlgorithmReport{algorithm("AES-CBC (256-bit key)", "AES-256", "CBC")},
			PRF:        []ikereport.AlgorithmReport{algorithm("AES128-XCBC", "AES-XCBC")},
		},
		{
			Encryption: []ikereport.AlgorithmReport{
				algorithm("AES-CCM-8 (256-bit key)", "AES-256", "CCM-8"),
				algorithm("AES-CCM-12 (256-bit key)", "AES-256", "CCM-12"),
				algorithm("AES-CCM-16 (256-bit key)", "AES-256", "CCM"),
			},
		},
	}}
	verdicts := judgeClient(Default(list.All()), &netreport.Client{IKE: report}, "ike")

	want := []string{
		"Encryption: AES-CCM-16 (256-bit key) (compliant-not-preferred; CCM: sound, but slower and less widely used than GCM)",
		"Encryption: AES-CCM-12 (256-bit key) (compliant-not-preferred; CCM-12: shorter integrity check than standard CCM)",
		"Encryption: AES-CCM-8 (256-bit key) (compliant-not-preferred; CCM-8: short integrity check)",
		"Encryption: AES-CBC (256-bit key) (compliant-not-preferred; CBC: the mode does not check integrity itself; AEAD modes are preferred)",
		"PRF: AES128-XCBC (compliant-not-preferred; AES-XCBC: sound, but rarely used: HMAC-SHA-2 or an AEAD cipher is preferred)",
	}
	if !slices.Equal(verdicts.Compliant, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(verdicts.Compliant, "\n"), strings.Join(want, "\n"))
	}
}

// Software-signing keys (package-signing and Secure Boot keys) are
// graded like roots: classical keys are non-compliant, with the reason that
// only their publisher can replace them.
// OpenPGP's composite keys are judged by their post-quantum half.
func TestSoftwareSigning(t *testing.T) {
	p := Default(list.All())
	cases := []struct {
		algorithm string
		bits      int
		curve     string
		want      string
	}{
		{"RSA", 4096, "", NonCompliant},
		{"RSA", 2048, "", NonCompliant},
		{"RSA", 1024, "", NonCompliant},
		{"DSA", 1024, "", NonCompliant},
		{"ECDSA", 256, "P-256", NonCompliant},
		{"ECDSA", 256, "brainpoolP256r1", NonCompliant},
		{"Ed25519", 256, "", NonCompliant},
		{"ML-DSA-65+Ed25519", 0, "", Compliant},
		{"ML-DSA-87+Ed448", 0, "", Compliant},
		{"SLH-DSA-SHAKE-256s", 0, "", Compliant},
	}
	for _, c := range cases {
		got := p.ClassifyAs(ProtocolTLS, UseSoftwareSigning, "key", certinfo.KeyPrimitives(c.algorithm, c.bits, c.curve))
		if got.Classification != c.want {
			t.Errorf("%s %d %s: got %s (%s), want %s", c.algorithm, c.bits, c.curve, got.Classification, got.Reason(), c.want)
		}
	}
	// Elsewhere an RSA key is still non-compliant.
	if got := p.ClassifyAs(ProtocolTLS, UseEndEntity, "key", certinfo.KeyPrimitives("RSA", 4096, "")); got.Classification != NonCompliant {
		t.Errorf("an RSA server key: %s", got.Classification)
	}
}

// judgeTLS judges a TLS report as the policy does for a server that has
// one.
// judgeClient judges a client report and gives one subject's verdicts.
func judgeClient(p *Policy, report *netreport.Client, name string) *judgement.Report {
	return p.JudgeClient(report).Of(name)
}

func judgeTLS(p *Policy, report *tlsreport.Report) *judgement.Report {
	return p.JudgeServer(&netreport.Server{TLS: report}).Of("tls")
}

// A policy file says which layout it has; one from before there was a number
// is the first, and one of a later Clavesight is refused with the reason,
// even where it has fields this version does not know.
func TestPolicyFormat(t *testing.T) {
	for text, want := range map[string]string{
		`{"name":"a"}`:                        "",
		`{"format":1,"name":"a"}`:             "",
		`{"format":0,"name":"a"}`:             "format",
		`{"format":2,"name":"a","levels":{}}`: "use a newer Clavesight",
	} {
		_, err := parse([]byte(text), list.All())
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
	if got := Default(list.All()).Format; got != CurrentFormat {
		t.Errorf("the built-in policy has format %d", got)
	}
}

// TestNotPreferredRulesHaveReasons: the reports write "compliant" for a rule
// that is compliant but not preferred, so only its reason tells a reader of
// plain text that something else would be better. Every such rule of the
// built-in policy must have one.
func TestNotPreferredRulesHaveReasons(t *testing.T) {
	p := Default(list.All())
	check := func(section string, rules map[string]Rule) {
		for name, rule := range rules {
			if rule.Classification == NotPreferred && rule.Reason == "" {
				t.Errorf("%s: %s is %s with no reason", section, name, NotPreferred)
			}
		}
	}
	check("primitives", p.Primitives)
	for use, rules := range p.Uses {
		check("use "+use, rules)
	}
	for protocol, rules := range p.Algorithms {
		check("algorithms of "+protocol, rules)
	}
}

// TestFormerWordsAreRefused: a policy file with the words used up to version
// 0.7 is refused, and the message gives the word to write now.
func TestFormerWordsAreRefused(t *testing.T) {
	for former, now := range map[string]string{"recommended": Compliant, "acceptable": NotPreferred} {
		_, err := parse([]byte(`{"name": "old", "primitives": {"P-256": {"classification": "`+former+`"}}}`), list.All())
		if err == nil || !strings.Contains(err.Error(), `"`+former+`" is now written "`+now+`"`) {
			t.Errorf("%s: got %v", former, err)
		}
	}
}
