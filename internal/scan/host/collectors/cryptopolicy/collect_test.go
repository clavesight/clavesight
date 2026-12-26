package cryptopolicy

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
)

// write puts a sample file under root.
func write(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// collected is what the report says of the crypto policy in root.
func collected(t *testing.T, root string) *cryptopolicyreport.Policy {
	t.Helper()
	report := &hostreport.Report{}
	Collector{}.Collect(report, root, nil)
	if len(report.Problems) != 0 {
		t.Errorf("problems: %q", report.Problems)
	}
	return report.CryptoPolicy
}

// names joins the names in a list, with a "?" after one with no primitives.
func names(list []settingreport.Algorithm) string {
	found := []string{}
	for _, a := range list {
		if len(a.Primitives) == 0 {
			a.Name += "?"
		}
		found = append(found, a.Name)
	}
	return strings.Join(found, ",")
}

// Each program's settings are put in the report under the names Clavesight
// uses, each once, with the files they came from.
func TestCollect(t *testing.T) {
	root := t.TempDir()
	write(t, root, cryptopolicyreport.StateFile, "DEFAULT\n")
	write(t, root, policyfiles.OpenSSLFile, "# comment\n\nnot a setting\nTLS.MinProtocol = TLSv1.2\n TLS.MaxProtocol = TLSv1.3\n"+
		"Groups = *?X25519MLKEM768:?x25519_mlkem768::/*X25519:secp256r1:P-256:newgroup\n#Groups = none\n"+
		"SignatureAlgorithms = ECDSA+SHA256:ecdsa_secp256r1_sha256:?mldsa65\n")
	write(t, root, policyfiles.SSHServerFile, "KexAlgorithms mlkem768x25519-sha256,, curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes256-ctr\nMACs hmac-sha2-256\n")
	write(t, root, policyfiles.GnuTLSFile, "[overrides]\ntls-enabled-group = GROUP-X25519-MLKEM768\n tls-enabled-group=GROUP-SECP256R1\ntls-enabled-group\ntls-enabled-mac = AEAD\n")
	write(t, root, policyfiles.NSSFile, "name=Policy\nconfig=\"disallow=ALL allow=HMAC-SHA256:mlkem768x25519:SECP256R1\"\n")
	write(t, root, policyfiles.LibsshFile, "KexAlgorithms ecdh-sha2-nistp256\n")
	write(t, root, policyfiles.SSHClientFile, "KexAlgorithms sntrup761x25519-sha512\n")

	write(t, root, "/etc/krb5.conf", "# To opt out, remove the link\nincludedir /etc/krb5.conf.d/\n\n[libdefaults]\n    permitted_enctypes = des3-cbc-sha1\n")
	write(t, root, "/etc/krb5.conf.d/crypto-policies", "[libdefaults]\npermitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts,camellia256-cts-cmac RC4-HMAC new-type\n")

	p := collected(t, root)
	for what, pair := range map[string][2]string{
		"TLS versions":   {names(p.TLSVersions), "TLS 1.2,TLS 1.3"},
		"TLS signatures": {names(p.TLSSignatureSchemes), "ecdsa_secp256r1_sha256,mldsa65"},
		"Kerberos":       {names(p.KerberosTypes), "aes256-cts-hmac-sha384-192,aes128-cts-hmac-sha1-96,camellia256-cts-cmac,arcfour-hmac,new-type?"},
		"SSH server":     {names(p.SSHServerKeyExchange), "mlkem768x25519-sha256,curve25519-sha256"},
		"SSH host keys":  {names(p.SSHServerHostKeys), "ssh-ed25519"},
		"libssh":         {names(p.LibsshKeyExchange), "ecdh-sha2-nistp256"},
		"SSH client":     {names(p.SSHClientKeyExchange), "sntrup761x25519-sha512"},
		"sub-policies":   {strings.Join(p.SubPolicies, ","), ""},
		"groups note":    {p.TLSGroupsNote, ""},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: %s, want %s", what, pair[0], pair[1])
		}
	}
	// The groups' full names are the catalogue's; what matters is how many are
	// left once other names for the same are dropped, and which come first.
	for what, test := range map[string]struct {
		list []settingreport.Algorithm
		want []string // a part of each name
	}{
		"OpenSSL": {p.TLSGroups, []string{"X25519MLKEM768", "x25519", "secp256r1", "newgroup?"}},
		"GnuTLS":  {p.GnuTLSGroups, []string{"X25519MLKEM768", "secp256r1"}},
		"NSS":     {p.NSSGroups, []string{"X25519MLKEM768", "secp256r1"}},
	} {
		got := strings.Split(names(test.list), ",")
		if !slices.EqualFunc(got, test.want, strings.Contains) {
			t.Errorf("%s: %q, want %q", what, got, test.want)
		}
	}
	if !p.GnuTLSSet || !p.NSSSet || !p.LibsshSet || !p.SSHClientSet {
		t.Errorf("lists that are set: %+v", p)
	}
	if want := []string{policyfiles.OpenSSLFile, policyfiles.SSHServerFile, policyfiles.GnuTLSFile, policyfiles.NSSFile, policyfiles.LibsshFile, policyfiles.SSHClientFile, policyfiles.KerberosFile}; !slices.Equal(p.Files, want) {
		t.Errorf("files: %q", p.Files)
	}
}

// Without its files a policy sets nothing, and says so with empty lists. A
// machine without one has no such part, and one that cannot be read is a
// problem.
func TestCollectLittle(t *testing.T) {
	if p := collected(t, t.TempDir()); p != nil {
		t.Errorf("no crypto policy: %+v", p)
	}
	root := t.TempDir()
	write(t, root, cryptopolicyreport.StateFile, "LEGACY")
	p := collected(t, root)
	if p.Name != "LEGACY" || p.SubPolicies == nil || len(p.Files) != 0 || p.TLSGroupsNote != "" || p.GnuTLSSet || p.NSSSet || p.LibsshSet || p.SSHClientSet || p.KerberosSet {
		t.Errorf("a policy without files: %+v", p)
	}
	for _, list := range [][]settingreport.Algorithm{p.TLSVersions, p.TLSGroups, p.TLSSignatureSchemes, p.SSHServerKeyExchange, p.SSHServerHostKeys,
		p.GnuTLSGroups, p.NSSGroups, p.LibsshKeyExchange, p.SSHClientKeyExchange, p.KerberosTypes} {
		if list == nil || len(list) != 0 {
			t.Errorf("a list that is not empty, or null: %v", list)
		}
	}
	write(t, root, policyfiles.OpenSSLFile, "MinProtocol = TLSv1.3\nMaxProtocol = TLSv1.3\n") // an older form
	if p := collected(t, root); names(p.TLSVersions) != "TLS 1.3" || p.TLSGroupsNote == "" {
		t.Errorf("an older form, without groups: %+v", p)
	}

	broken := t.TempDir()
	write(t, broken, cryptopolicyreport.StateFile+"/in-the-way", "")
	report := &hostreport.Report{}
	Collector{}.Collect(report, broken, nil)
	if runtime.GOOS != "windows" && (report.CryptoPolicy != nil || len(report.Problems) != 1) { // Windows calls it not there
		t.Errorf("a folder in the file's place: %+v, %q", report.CryptoPolicy, report.Problems)
	}
}
