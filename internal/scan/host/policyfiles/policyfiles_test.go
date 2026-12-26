package policyfiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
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

// TestCryptoPolicyRHEL9 uses the files of RHEL 9.9 with "DEFAULT:PQ" set
// (copied from Red Hat's UBI 9 image).
func TestCryptoPolicyRHEL9(t *testing.T) {
	root := t.TempDir()
	write(t, root, cryptopolicyreport.StateFile, "DEFAULT:PQ\n")
	write(t, root, OpenSSLFile, `CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
SignatureAlgorithms = ?mldsa65:ECDSA+SHA256:ed25519:rsa_pss_rsae_sha256:RSA+SHA224
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768/*X25519:secp256r1:ffdhe2048
`)
	write(t, root, SSHServerFile, `Ciphers aes256-gcm@openssh.com,aes128-ctr
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256
HostKeyAlgorithms ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256
`)

	policy, err := Read(root)
	if err != nil || policy == nil {
		t.Fatal(policy, err)
	}
	if policy.Name != "DEFAULT:PQ" || policy.Base != "DEFAULT" || strings.Join(policy.SubPolicies, ",") != "PQ" {
		t.Errorf("name: %+v", policy)
	}
	if policy.TLSMinProtocol != "TLSv1.2" || policy.TLSMaxProtocol != "TLSv1.3" {
		t.Errorf("versions: %q %q", policy.TLSMinProtocol, policy.TLSMaxProtocol)
	}
	if got := strings.Join(policy.TLSGroups, ","); got != "X25519MLKEM768,x25519_mlkem768,SecP256r1MLKEM768,X25519,secp256r1,ffdhe2048" || !policy.TLSGroupsSet {
		t.Errorf("groups: %s", got)
	}
	if got := strings.Join(policy.TLSSignatures, ","); got != "mldsa65,ECDSA+SHA256,ed25519,rsa_pss_rsae_sha256,RSA+SHA224" {
		t.Errorf("signatures: %s", got)
	}
	if strings.Join(policy.SSHServerKeyExchange, ",") != "mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256" ||
		strings.Join(policy.SSHServerHostKeys, ",") != "ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256" {
		t.Errorf("SSH: %v %v", policy.SSHServerKeyExchange, policy.SSHServerHostKeys)
	}
}

// TestCryptoPolicyRHEL8: no Groups line (OpenSSL's defaults apply).
func TestCryptoPolicyRHEL8(t *testing.T) {
	root := t.TempDir()
	write(t, root, cryptopolicyreport.StateFile, "DEFAULT")
	write(t, root, OpenSSLFile, "TLS.MinProtocol = TLSv1.2\nSignatureAlgorithms = ECDSA+SHA256:RSA+SHA1\n")
	policy, _ := Read(root)
	if policy.TLSGroupsSet || len(policy.TLSGroups) != 0 || !policy.TLSSignaturesSet || policy.SSHSettingsFile != "" {
		t.Errorf("%+v", policy)
	}

	// No crypto policies at all (Debian, for example).
	if policy, err := Read(t.TempDir()); policy != nil || err != nil {
		t.Errorf("without crypto policies: %+v %v", policy, err)
	}
}

func TestSSHServerSettingsRHEL8(t *testing.T) {
	// The form RHEL 8 writes (shortened).
	text := "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com -oKexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha1 -oHostKeyAlgorithms=ssh-ed25519,ssh-rsa'"
	settings := sshServerSettings(text)
	if settings["KexAlgorithms"] != "curve25519-sha256,diffie-hellman-group14-sha1" || settings["HostKeyAlgorithms"] != "ssh-ed25519,ssh-rsa" {
		t.Errorf("RHEL 8 form: %v", settings)
	}
	// The RHEL 9 form.
	settings = sshServerSettings("KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n")
	if settings["KexAlgorithms"] != "curve25519-sha256" || settings["HostKeyAlgorithms"] != "ssh-ed25519" {
		t.Errorf("RHEL 9 form: %v", settings)
	}
}

// TestCryptoPolicyOtherBackEnds uses the files of AlmaLinux 10 (FIPS policy,
// shortened): GnuTLS, NSS, libssh and the OpenSSH client each have their
// own file, and libssh has a key exchange that the OpenSSH ones do not.
func TestCryptoPolicyOtherBackEnds(t *testing.T) {
	root := t.TempDir()
	write(t, root, cryptopolicyreport.StateFile, "FIPS\n")
	write(t, root, GnuTLSFile, `[global]
override-mode = allowlist

[overrides]
tls-enabled-group = GROUP-X25519-MLKEM768
tls-enabled-group = GROUP-SECP256R1
tls-enabled-group = GROUP-FFDHE2048
`)
	write(t, root, NSSFile, `library=
name=Policy
NSS=flags=policyOnly,moduleDB
config="disallow=ALL allow=HMAC-SHA256:mlkem768x25519:secp256r1mlkem768:SECP256R1:aes256-gcm/ssl:ECDSA:RSA-MIN=2048"
`)
	write(t, root, LibsshFile, "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\n")
	write(t, root, SSHClientFile, "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768nistp256-sha256,ecdh-sha2-nistp256\n")

	policy, err := Read(root)
	if err != nil || policy == nil {
		t.Fatal(policy, err)
	}
	if got := strings.Join(policy.GnuTLSGroups, ","); got != "GROUP-X25519-MLKEM768,GROUP-SECP256R1,GROUP-FFDHE2048" || !policy.GnuTLSGroupsSet {
		t.Errorf("GnuTLS: %s", got)
	}
	if !policy.NSSAllowedSet || len(policy.NSSAllowed) != 7 || policy.NSSAllowed[1] != "mlkem768x25519" {
		t.Errorf("NSS: %v %v", policy.NSSAllowedSet, policy.NSSAllowed)
	}
	if strings.Join(policy.LibsshKeyExchange, ",") != "mlkem768x25519-sha256,ecdh-sha2-nistp256" ||
		strings.Join(policy.SSHClientKeyExchange, ",") != "mlkem768nistp256-sha256,ecdh-sha2-nistp256" ||
		!policy.LibsshKeyExchangeSet || !policy.SSHClientKexSet {
		t.Errorf("libssh %v, client %v", policy.LibsshKeyExchange, policy.SSHClientKeyExchange)
	}

	// Without the files, nothing is set.
	empty := t.TempDir()
	write(t, empty, cryptopolicyreport.StateFile, "DEFAULT\n")
	if policy, _ := Read(empty); policy.GnuTLSGroupsSet || policy.NSSAllowedSet || policy.LibsshKeyExchangeSet || policy.SSHClientKexSet {
		t.Errorf("empty: %+v", policy)
	}
}

// NSS's list is the whole answer only after "disallow=ALL".
func TestReadNSS(t *testing.T) {
	for config, want := range map[string]bool{`"disallow=ALL allow=SECP256R1"`: true, `"allow=SECP256R1"`: false, `""`: false, `"flags=x disallow=ALL"`: false} {
		root := t.TempDir()
		write(t, root, cryptopolicyreport.StateFile, "DEFAULT")
		write(t, root, NSSFile, "config="+config+"\n")
		if p, _ := Read(root); p.NSSAllowedSet != want {
			t.Errorf("%s: %v", config, p.NSSAllowedSet)
		}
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
		"lines":        {map[string]string{SSHServerFile: "Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa"}, SSHServerFile, false},
		"options":      {map[string]string{SSHServerFile: "# RHEL 8\n" + options}, SSHServerFile, true},
		"an old name":  {map[string]string{sshServerFileV1: options}, sshServerFileV1, true},
		"both of them": {map[string]string{SSHServerFile: options, sshServerFileV1: "Ciphers none"}, SSHServerFile, true},
	} {
		root := t.TempDir()
		write(t, root, cryptopolicyreport.StateFile, "DEFAULT")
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

// Kerberos follows the policy only through its own link, brought in before any setting of
// its own.
func TestReadKerberos(t *testing.T) {
	const policy, brings = "[libdefaults]\npermitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128\n", "includedir /etc/krb5.conf.d/\n"
	for name, test := range map[string]struct {
		files map[string]string
		want  string
		set   bool
	}{
		"follows":            {map[string]string{kerberosSettings: brings, kerberosLink: policy}, "aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128", true},
		"no slash":           {map[string]string{kerberosSettings: "includedir  /etc/krb5.conf.d", kerberosLink: policy}, "aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128", true},
		"its own afterwards": {map[string]string{kerberosSettings: brings + "permitted_enctypes = rc4-hmac", kerberosLink: policy}, "aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128", true},
		"its own first":      {map[string]string{kerberosSettings: "permitted_enctypes = rc4-hmac\n" + brings, kerberosLink: policy}, "", false},
		"after a tab":        {map[string]string{kerberosSettings: "\t" + brings, kerberosLink: policy}, "", false},
		"another file first": {map[string]string{kerberosSettings: brings, kerberosLink: policy, kerberosFolder + "/a.conf": "[libdefaults]\npermitted_enctypes = rc4-hmac"}, "", false},
		"link removed":       {map[string]string{kerberosSettings: brings}, "", false},
		"not brought in":     {map[string]string{kerberosSettings: "#" + brings, kerberosLink: policy}, "", false},
		"no Kerberos":        {map[string]string{}, "", false},
		"sets nothing":       {map[string]string{kerberosSettings: brings, kerberosLink: "[libdefaults]\n"}, "", false},
	} {
		root := t.TempDir()
		write(t, root, cryptopolicyreport.StateFile, "DEFAULT")
		write(t, root, KerberosFile, policy) // there whether or not anything reads it
		for file, text := range test.files {
			write(t, root, file, text)
		}
		p, err := Read(root)
		if err != nil || p.KerberosTypes == nil || strings.Join(p.KerberosTypes, " ") != test.want || p.KerberosSet != test.set {
			t.Errorf("%s: %q, set %v, %v", name, p.KerberosTypes, p.KerberosSet, err)
		}
	}
}
