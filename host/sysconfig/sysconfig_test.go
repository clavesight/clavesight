package sysconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	write(t, root, policyStateFile, "DEFAULT:PQ\n")
	write(t, root, opensslBackEndFile, `CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
SignatureAlgorithms = ?mldsa65:ECDSA+SHA256:ed25519:rsa_pss_rsae_sha256:RSA+SHA224
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768/*X25519:secp256r1:ffdhe2048
`)
	write(t, root, opensshServerFile, `Ciphers aes256-gcm@openssh.com,aes128-ctr
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256
HostKeyAlgorithms ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256
`)

	policy, err := ReadCryptoPolicy(root)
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
	write(t, root, policyStateFile, "DEFAULT")
	write(t, root, opensslBackEndFile, "TLS.MinProtocol = TLSv1.2\nSignatureAlgorithms = ECDSA+SHA256:RSA+SHA1\n")
	policy, _ := ReadCryptoPolicy(root)
	if policy.TLSGroupsSet || len(policy.TLSGroups) != 0 || !policy.TLSSignaturesSet || policy.SSHSettingsFile != "" {
		t.Errorf("%+v", policy)
	}

	// No crypto policies at all (Debian, for example).
	if policy, err := ReadCryptoPolicy(t.TempDir()); policy != nil || err != nil {
		t.Errorf("without crypto policies: %+v %v", policy, err)
	}
}

func TestFIPS(t *testing.T) {
	root := t.TempDir()
	if ReadFIPS(root) != FIPSUnknown {
		t.Error("missing file should be unknown")
	}
	write(t, root, fipsFile, "1\n")
	if ReadFIPS(root) != FIPSOn {
		t.Error("1 should be on")
	}
	write(t, root, fipsFile, "0\n")
	if ReadFIPS(root) != FIPSOff {
		t.Error("0 should be off")
	}
}

// TestOpenSSLConfig uses the important parts of RHEL 9's openssl.cnf, with
// the legacy provider switched on and a setting made in the file itself.
func TestOpenSSLConfig(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/pki/tls/openssl.cnf", `HOME = .
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
ssl_conf = ssl_module

[provider_sect]
default = default_sect
legacy = legacy_sect
##fips = fips_sect

[default_sect]
activate = 1

[legacy_sect]
activate = 1

#Place the third party provider configuration files into this folder
.include /etc/pki/tls/openssl.d

[ ssl_module ]
system_default = crypto_policy

[ crypto_policy ]
.include = /etc/crypto-policies/back-ends/opensslcnf.config
MinProtocol = TLSv1.3
`)
	config, err := ReadOpenSSLConfig(root, "/etc/pki/tls")
	if err != nil || config == nil {
		t.Fatal(config, err)
	}
	if config.Path != "/etc/pki/tls/openssl.cnf" || !config.UsesCryptoPolicy ||
		strings.Join(config.Includes, ",") != "/etc/pki/tls/openssl.d,/etc/crypto-policies/back-ends/opensslcnf.config" {
		t.Errorf("includes: %+v", config)
	}
	if strings.Join(config.Providers, ",") != "default,legacy" {
		t.Errorf("providers: %v", config.Providers)
	}
	if strings.Join(config.Settings, ",") != "MinProtocol = TLSv1.3" {
		t.Errorf("settings: %v", config.Settings)
	}
	if config, err := ReadOpenSSLConfig(root, "/nowhere"); config != nil || err != nil {
		t.Errorf("missing file: %v %v", config, err)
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
	write(t, root, policyStateFile, "FIPS\n")
	write(t, root, gnutlsBackEndFile, `[global]
override-mode = allowlist

[overrides]
tls-enabled-group = GROUP-X25519-MLKEM768
tls-enabled-group = GROUP-SECP256R1
tls-enabled-group = GROUP-FFDHE2048
`)
	write(t, root, nssBackEndFile, `library=
name=Policy
NSS=flags=policyOnly,moduleDB
config="disallow=ALL allow=HMAC-SHA256:mlkem768x25519:secp256r1mlkem768:SECP256R1:aes256-gcm/ssl:ECDSA:RSA-MIN=2048"
`)
	write(t, root, libsshBackEndFile, "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256\n")
	write(t, root, opensshClientFile, "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768nistp256-sha256,ecdh-sha2-nistp256\n")

	policy, err := ReadCryptoPolicy(root)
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
	write(t, empty, policyStateFile, "DEFAULT\n")
	if policy, _ := ReadCryptoPolicy(empty); policy.GnuTLSGroupsSet || policy.NSSAllowedSet || policy.LibsshKeyExchangeSet || policy.SSHClientKexSet {
		t.Errorf("empty: %+v", policy)
	}
}
