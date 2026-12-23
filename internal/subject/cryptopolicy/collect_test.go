package cryptopolicy

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// collected is what the report says of the crypto policy in root.
func collected(t *testing.T, root string) *cryptopolicyreport.Policy {
	t.Helper()
	report := &hostreport.Report{}
	Subject{}.Collect(report, root, nil)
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
	write(t, root, policyStateFile, "DEFAULT\n")
	write(t, root, opensslBackEndFile, "# comment\n\nnot a setting\nTLS.MinProtocol = TLSv1.2\n TLS.MaxProtocol = TLSv1.3\n"+
		"Groups = *?X25519MLKEM768:?x25519_mlkem768::/*X25519:secp256r1:P-256:newgroup\n#Groups = none\n"+
		"SignatureAlgorithms = ECDSA+SHA256:ecdsa_secp256r1_sha256:?mldsa65\n")
	write(t, root, opensshServerFile, "KexAlgorithms mlkem768x25519-sha256,, curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes256-ctr\nMACs hmac-sha2-256\n")
	write(t, root, gnutlsBackEndFile, "[overrides]\ntls-enabled-group = GROUP-X25519-MLKEM768\n tls-enabled-group=GROUP-SECP256R1\ntls-enabled-group\ntls-enabled-mac = AEAD\n")
	write(t, root, nssBackEndFile, "name=Policy\nconfig=\"disallow=ALL allow=HMAC-SHA256:mlkem768x25519:SECP256R1\"\n")
	write(t, root, libsshBackEndFile, "KexAlgorithms ecdh-sha2-nistp256\n")
	write(t, root, opensshClientFile, "KexAlgorithms sntrup761x25519-sha512\n")

	p := collected(t, root)
	for what, pair := range map[string][2]string{
		"TLS versions":   {names(p.TLSVersions), "TLS 1.2,TLS 1.3"},
		"TLS signatures": {names(p.TLSSignatureSchemes), "ecdsa_secp256r1_sha256,mldsa65"},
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
	if want := []string{opensslBackEndFile, opensshServerFile, gnutlsBackEndFile, nssBackEndFile, libsshBackEndFile, opensshClientFile}; !slices.Equal(p.Files, want) {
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
	write(t, root, policyStateFile, "LEGACY")
	p := collected(t, root)
	if p.Name != "LEGACY" || p.SubPolicies == nil || len(p.Files) != 0 || p.TLSGroupsNote != "" || p.GnuTLSSet || p.NSSSet || p.LibsshSet || p.SSHClientSet {
		t.Errorf("a policy without files: %+v", p)
	}
	for _, list := range [][]settingreport.Algorithm{p.TLSVersions, p.TLSGroups, p.TLSSignatureSchemes, p.SSHServerKeyExchange, p.SSHServerHostKeys,
		p.GnuTLSGroups, p.NSSGroups, p.LibsshKeyExchange, p.SSHClientKeyExchange} {
		if list == nil || len(list) != 0 {
			t.Errorf("a list that is not empty, or null: %v", list)
		}
	}
	write(t, root, opensslBackEndFile, "MinProtocol = TLSv1.3\nMaxProtocol = TLSv1.3\n") // an older form
	if p := collected(t, root); names(p.TLSVersions) != "TLS 1.3" || p.TLSGroupsNote == "" {
		t.Errorf("an older form, without groups: %+v", p)
	}

	broken := t.TempDir()
	write(t, broken, policyStateFile+"/in-the-way", "")
	report := &hostreport.Report{}
	Subject{}.Collect(report, broken, nil)
	if runtime.GOOS != "windows" && (report.CryptoPolicy != nil || len(report.Problems) != 1) { // Windows calls it not there
		t.Errorf("a folder in the file's place: %+v, %q", report.CryptoPolicy, report.Problems)
	}
}

// What the SSH server is given, in each of the places and forms it is kept.
func TestReadSSHServer(t *testing.T) {
	const options = "CRYPTO_POLICY='-oCiphers=aes256-ctr -v -oMACs=hmac-sha2-256 -oKexAlgorithms=curve25519-sha256 -oHostKeyAlgorithms=ssh-rsa'\n"
	for name, test := range map[string]struct {
		files       map[string]string
		file        string
		commandLine bool
	}{
		"lines":        {map[string]string{opensshServerFile: "Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa"}, opensshServerFile, false},
		"options":      {map[string]string{opensshServerFile: "# RHEL 8\n" + options}, opensshServerFile, true},
		"an old name":  {map[string]string{opensshServerFileV1: options}, opensshServerFileV1, true},
		"both of them": {map[string]string{opensshServerFile: options, opensshServerFileV1: "Ciphers none"}, opensshServerFile, true},
	} {
		root := t.TempDir()
		write(t, root, policyStateFile, "DEFAULT")
		for file, text := range test.files {
			write(t, root, file, text)
		}
		p, err := Read(root)
		if err != nil || p.SSHSettingsFile != test.file || p.SSHOnCommandLine != test.commandLine ||
			strings.Join(p.SSHServerCiphers, ",") != "aes256-ctr" || strings.Join(p.SSHServerMACs, ",") != "hmac-sha2-256" ||
			strings.Join(p.SSHServerKeyExchange, ",") != "curve25519-sha256" || strings.Join(p.SSHServerHostKeys, ",") != "ssh-rsa" {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
}

// NSS's list is the whole answer only after "disallow=ALL".
func TestReadNSS(t *testing.T) {
	for config, want := range map[string]bool{`"disallow=ALL allow=SECP256R1"`: true, `"allow=SECP256R1"`: false, `""`: false, `"flags=x disallow=ALL"`: false} {
		root := t.TempDir()
		write(t, root, policyStateFile, "DEFAULT")
		write(t, root, nssBackEndFile, "config="+config+"\n")
		if p, _ := Read(root); p.NSSAllowedSet != want {
			t.Errorf("%s: %v", config, p.NSSAllowedSet)
		}
	}
}
