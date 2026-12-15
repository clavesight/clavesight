package hostscan

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject/openssh"
	"golang.org/x/crypto/ssh"
)

func TestKexAnswer(t *testing.T) {
	for _, test := range []struct{ setting, version, want string }{
		{"", "10.0", hostreport.ReadyYes},
		{"", "8.9", hostreport.ReadyNo},
		{"", "", hostreport.ReadyUnknown},
		{"curve25519-sha256,ecdh-sha2-nistp256", "10.0", hostreport.ReadyNo},
		{"mlkem768x25519-sha256,curve25519-sha256", "", hostreport.ReadyYes},
		{"sntrup761*,curve25519-sha256", "", hostreport.ReadyYes},
		{"+diffie-hellman-group14-sha1", "10.0", hostreport.ReadyYes},
		{"+diffie-hellman-group14-sha1", "8.0", hostreport.ReadyNo},
		{"+sntrup761x25519-sha512@openssh.com", "8.5", hostreport.ReadyYes},
		{"-sntrup761*", "9.6", hostreport.ReadyNo},
		{"-sntrup761*", "9.9", hostreport.ReadyYes}, // mlkem768 is left
		{"-sntrup761*,mlkem*", "10.0", hostreport.ReadyNo},
		{"^curve25519-sha256", "10.0", hostreport.ReadyYes},
	} {
		if got, why := openssh.KexAnswer(test.setting, test.version); got != test.want {
			t.Errorf("%q with %q: %s (%s), want %s", test.setting, test.version, got, why, test.want)
		}
	}
}

// TestReadSSHDConfig: the first value wins, includes are read where they
// stand, and a Match block's lines do not count.
func TestReadSSHDConfig(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/sshd_config"),
		"# KexAlgorithms nothing\nInclude sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n")
	config := sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if config.KexAlgorithms != "curve25519-sha256" {
		t.Errorf("main file: %+v", config)
	}

	write(t, filepath.Join(root, "etc/ssh/sshd_config.d/10-match.conf"), "Match User x\n  KexAlgorithms nothing\n")
	write(t, filepath.Join(root, "etc/ssh/sshd_config.d/50-kex.conf"), "kexalgorithms=\"mlkem768x25519-sha256\" # why\n")
	config = sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if config.KexAlgorithms != "mlkem768x25519-sha256" || config.KexFile != "/etc/ssh/sshd_config.d/50-kex.conf" {
		t.Errorf("included file: %+v", config)
	}
	if sysconfig.ReadSSHDConfig(root, "/usr/local/etc/ssh/sshd_config") != nil {
		t.Error("a missing file should give nil")
	}
}

// TestSSHDCiphersAndMACs: Ciphers and MACs are read first-wins, like
// KexAlgorithms, and their names are listed with their building blocks; a
// "-" list removes names, so it lists none.
func TestSSHDCiphersAndMACs(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/sshd_config"),
		"Include sshd_config.d/*.conf\nCiphers aes128-ctr\nMACs -hmac-sha1\n")
	write(t, filepath.Join(root, "etc/ssh/sshd_config.d/50-symmetric.conf"),
		"Ciphers +aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\nMatch User x\n  MACs hmac-md5\n")
	config := sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if config.Ciphers != "+aes256-gcm@openssh.com,chacha20-poly1305@openssh.com" || config.CiphersFile != "/etc/ssh/sshd_config.d/50-symmetric.conf" {
		t.Errorf("Ciphers: %q in %q", config.Ciphers, config.CiphersFile)
	}
	if config.MACs != "-hmac-sha1" || config.MACsFile != "/etc/ssh/sshd_config" {
		t.Errorf("MACs: %q in %q", config.MACs, config.MACsFile)
	}

	ciphers := openssh.SymmetricNames(config.Ciphers, sshreport.CipherPrimitives)
	if len(ciphers) != 2 || ciphers[0].Name != "aes256-gcm@openssh.com" || strings.Join(ciphers[0].Primitives, ",") != "AES-256,GCM" {
		t.Errorf("ciphers listed: %+v", ciphers)
	}
	if macs := openssh.SymmetricNames(config.MACs, sshreport.MACPrimitives); len(macs) != 0 {
		t.Errorf("a removal list should list nothing: %+v", macs)
	}
}

func TestSSHServerParts(t *testing.T) {
	report := &hostreport.Report{PackageManager: "dpkg",
		Packages:   []hostreport.Package{{Name: "openssh-server", Version: "1:10.0p1-7"}},
		SSHServers: []hostreport.SSHServer{{Path: "/etc/ssh/sshd_config", KexSetting: "curve25519-sha256", KexSetIn: "/etc/ssh/sshd_config"}}}
	report.PQReadiness = Assess(report)
	if r := report.PQReadiness; r.SSH != hostreport.ReadyNo {
		t.Errorf("SSH %s: %+v", r.SSH, r.Parts)
	}
	// Settings left behind by a removed server do not count.
	report.Packages = nil
	report.PQReadiness = Assess(report)
	if r := report.PQReadiness; r.SSH != hostreport.ReadyNone {
		t.Errorf("without the package: %s", r.SSH)
	}
}

func TestSSHDVersion(t *testing.T) {
	root := t.TempDir()
	for text, want := range map[string]string{
		"x\x00OpenSSH_7.4*\x00OpenSSH_10.0p2\x00":    "10.0",
		"OpenSSH_7.4\x00OpenSSH_for_Windows_9.5\x00": "9.5",
		"OpenSSH_6.6.1*\x00":                         "",
	} {
		write(t, filepath.Join(root, "usr/sbin/sshd"), text)
		if got, _, found := sysconfig.SSHDVersion(root, "/usr/sbin/sshd"); got != want || !found {
			t.Errorf("%q: %q %v", text, got, found)
		}
	}
	if _, _, found := sysconfig.SSHDVersion(root, "/usr/local/sbin/sshd"); found {
		t.Error("no such program")
	}
}

func TestWindowsKexAnswer(t *testing.T) {
	for _, test := range []struct{ setting, version, want string }{
		{"", "9.5", hostreport.ReadyNo},
		{"mlkem768x25519-sha256", "9.5", hostreport.ReadyNo},
		{"", "9.8", hostreport.ReadyNo},
		{"", "10.0", hostreport.ReadyYes},
		{"curve25519-sha256", "10.0", hostreport.ReadyNo},
		{"", "", hostreport.ReadyUnknown},
	} {
		if got, why := openssh.WindowsKexAnswer(test.setting, test.version); got != test.want {
			t.Errorf("%q with %q: %s (%s)", test.setting, test.version, got, why)
		}
	}
}

func TestProgramOf(t *testing.T) {
	for command, want := range map[string]string{
		`C:\Windows\System32\OpenSSH\sshd.exe`:     `C:\Windows\System32\OpenSSH\sshd.exe`,
		`"C:\Program Files\OpenSSH\sshd.exe" -f x`: `C:\Program Files\OpenSSH\sshd.exe`,
		`C:\Program Files\OpenSSH\sshd.exe -E log`: `C:\Program Files\OpenSSH\sshd.exe`,
	} {
		if got := programOf(command); got != want {
			t.Errorf("%s: %s", command, got)
		}
	}
}

// TestSSHHostKeys: HostKey lines add up, HostKeyAlgorithms is first-wins,
// and the keys are read from the .pub files; with no HostKey line the
// default files are used.
func TestSSHHostKeys(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/sshd_config"),
		"HostKey /etc/ssh/custom_key\nKexAlgorithms curve25519-sha256\nInclude sshd_config.d/*.conf\nHostKeyAlgorithms ssh-ed25519\nHostKey /etc/ssh/ssh_host_ed25519_key\n")
	write(t, filepath.Join(root, "etc/ssh/sshd_config.d/10.conf"), "HostKeyAlgorithms ssh-rsa\nHostKey /etc/ssh/missing_key\n")
	config := sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if config.HostKeyAlgorithms != "ssh-rsa" || config.HostKeyAlgorithmsFile != "/etc/ssh/sshd_config.d/10.conf" {
		t.Errorf("HostKeyAlgorithms: %+v", config)
	}
	want := []string{"/etc/ssh/custom_key", "/etc/ssh/missing_key", "/etc/ssh/ssh_host_ed25519_key"}
	if len(config.HostKeys) != 3 || config.HostKeys[0] != want[0] || config.HostKeys[1] != want[1] || config.HostKeys[2] != want[2] {
		t.Errorf("HostKeys: %v", config.HostKeys)
	}

	const ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl comment\n"
	write(t, filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"), ed25519)
	write(t, filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"), "private")
	write(t, filepath.Join(root, "etc/ssh/ssh_host_rsa_key"), "private, no .pub")

	// Defaults: the ed25519 key is read, the RSA key's .pub is missing (said),
	// the ECDSA one does not exist (not said).
	keys := readSSHHostKeys(root, "/etc/ssh", nil)
	if len(keys) != 2 {
		t.Fatalf("default keys: %+v", keys)
	}
	if keys[0].Note == "" || keys[0].Path != "/etc/ssh/ssh_host_rsa_key" {
		t.Errorf("RSA without .pub: %+v", keys[0])
	}
	if keys[1].Kind != "Ed25519" || keys[1].Type != "ssh-ed25519" || keys[1].SHA256Fingerprint == "" ||
		len(keys[1].Algorithm.Primitives) != 1 || keys[1].Algorithm.Primitives[0] != "Ed25519" {
		t.Errorf("ed25519: %+v", keys[1])
	}

	// Named files: a missing one is always said.
	if keys := readSSHHostKeys(root, "/etc/ssh", []string{"/etc/ssh/nothing"}); len(keys) != 1 || keys[0].Note == "" {
		t.Errorf("named but missing: %+v", keys)
	}
}

func TestHostKeyOffered(t *testing.T) {
	for _, test := range []struct {
		keyType, setting, version string
		certificate               bool // the key has a HostCertificate
		want                      bool
	}{
		{"ssh-ed25519", "", "", false, true},
		{"ssh-ed25519", "ecdsa-sha2-nistp256,rsa-sha2-256", "", false, false},
		{"ssh-rsa", "ecdsa-sha2-nistp256,rsa-sha2-256-cert-v01@openssh.com", "", true, true},
		{"ssh-rsa", "ecdsa-sha2-nistp256,rsa-sha2-256-cert-v01@openssh.com", "", false, false}, // no certificate to offer
		{"ssh-rsa", "ssh-rsa", "", false, true},
		{"ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "", true, true},
		{"ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "", false, false},
		{"ssh-ed25519", "-ssh-rsa", "", false, true},
		{"ecdsa-sha2-nistp256", "ecdsa-sha2-*", "", false, true},
		{"ssh-rsa", "rsa-*", "", false, true},
		// "-" takes names out of the default list.
		{"ssh-ed25519", "-ssh-ed25519*", "", true, false},
		{"ssh-ed25519", "-ssh-ed25519", "", false, false},
		{"ssh-ed25519", "-ssh-ed25519", "", true, true}, // the certificate form is left
		{"ssh-ed25519", "-ssh-ed25519,ssh-ed25519-cert-v01@openssh.com", "", true, false},
		{"ssh-ed25519", "-*", "", true, false},
		{"ssh-rsa", "-rsa-sha2-*", "", false, true},     // ssh-rsa itself, on an old release
		{"ssh-rsa", "-rsa-sha2-*", "9.9", false, false}, // not in the default since 8.8
		{"ssh-rsa", "-rsa-sha2-*,ssh-rsa*", "", false, false},
		{"ecdsa-sha2-nistp384", "-ecdsa-sha2-nistp384*", "", false, false},
		{"ecdsa-sha2-nistp384", "-ecdsa-sha2-nistp256*", "", false, true},
		{"sk-ssh-ed25519@openssh.com", "-sk-*", "", true, false},
		{"ssh-ed25519", "+ssh-rsa", "", false, true},
		{"ssh-rsa", "^ssh-ed25519", "", false, true},
	} {
		if got := hostKeyOffered(test.keyType, test.setting, test.version, test.certificate); got != test.want {
			t.Errorf("%s in %q (version %q, certificate %v): %v", test.keyType, test.setting, test.version, test.certificate, got)
		}
	}
}

// TestSSHHostCertificates: a HostCertificate line names an OpenSSH
// certificate, which is described with the host key inside it and the
// authority's key that signed it. Expired and unreadable ones are said so.
func TestSSHHostCertificates(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/sshd_config"),
		"HostCertificate /etc/ssh/good-cert.pub\nHostCertificate /etc/ssh/old-cert.pub\nHostCertificate /etc/ssh/missing-cert.pub\n"+
			"HostCertificate /etc/ssh/plain.pub\n")
	config := sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if len(config.HostCertificates) != 4 {
		t.Fatalf("HostCertificate lines: %v", config.HostCertificates)
	}

	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caKey)
	hostPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewPublicKey(hostPublic)
	sign := func(before uint64) []byte {
		certificate := &ssh.Certificate{Key: hostKey, KeyId: "host1", Serial: 7, CertType: ssh.HostCert,
			ValidPrincipals: []string{"host1.example.test"}, ValidAfter: 0, ValidBefore: before}
		if err := certificate.SignCert(rand.Reader, caSigner); err != nil {
			t.Fatal(err)
		}
		return ssh.MarshalAuthorizedKey(certificate)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	write(t, filepath.Join(root, "etc/ssh/good-cert.pub"), string(sign(uint64(now.Add(24*time.Hour).Unix()))))
	write(t, filepath.Join(root, "etc/ssh/old-cert.pub"), string(sign(uint64(now.Add(-24*time.Hour).Unix()))))
	write(t, filepath.Join(root, "etc/ssh/plain.pub"), string(ssh.MarshalAuthorizedKey(hostKey)))

	certs := readSSHHostCertificates(root, config.HostCertificates, now)
	if len(certs) != 4 {
		t.Fatalf("%d certificates", len(certs))
	}
	good := certs[0]
	if good.Note != "" || good.KeyID != "host1" || good.Serial != 7 || good.Expired ||
		good.KeyKind != "Ed25519" || good.AuthorityKind != "Ed25519" || good.AuthoritySHA256 == "" ||
		len(good.Principals) != 1 || good.Principals[0] != "host1.example.test" {
		t.Errorf("good certificate: %+v", good)
	}
	if !certs[1].Expired {
		t.Errorf("expired certificate not marked: %+v", certs[1])
	}
	if !strings.Contains(certs[2].Note, "could not read") {
		t.Errorf("missing file: %+v", certs[2])
	}
	if !strings.Contains(certs[3].Note, "no OpenSSH certificate") {
		t.Errorf("a plain key is not a certificate: %+v", certs[3])
	}
	if !hasCertificate(certs, "ssh-ed25519") || hasCertificate(certs, "ssh-rsa") {
		t.Error("hasCertificate: the certificate is for an Ed25519 key")
	}
}

// TestSSHAuthorityKeys: TrustedUserCAKeys (one key a line) and the
// "@cert-authority" lines of a known hosts file give the authorities a
// machine trusts; plain host keys, "@revoked" lines and comments are not.
func TestSSHAuthorityKeys(t *testing.T) {
	root := t.TempDir()
	_, key1, _ := ed25519.GenerateKey(rand.Reader)
	_, key2, _ := ed25519.GenerateKey(rand.Reader)
	signer1, _ := ssh.NewSignerFromKey(key1)
	signer2, _ := ssh.NewSignerFromKey(key2)
	line1 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer1.PublicKey())))
	line2 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer2.PublicKey())))

	write(t, filepath.Join(root, "etc/ssh/sshd_config"), "TrustedUserCAKeys /etc/ssh/user_ca.pub\nTrustedUserCAKeys /etc/ssh/ignored.pub\n")
	config := sysconfig.ReadSSHDConfig(root, "/etc/ssh/sshd_config")
	if config.TrustedUserCAKeys != "/etc/ssh/user_ca.pub" {
		t.Fatalf("the first value wins: %q", config.TrustedUserCAKeys)
	}
	write(t, filepath.Join(root, "etc/ssh/user_ca.pub"), "# the company's CA\n"+line1+" company-ca\n\nnot a key\n")
	keys := openssh.ReadAuthorityKeys(root, "/etc/ssh/user_ca.pub", false)
	if len(keys) != 2 || keys[0].Note != "" || keys[0].Kind != "Ed25519" || keys[0].SHA256Fingerprint == "" || keys[1].Note == "" {
		t.Errorf("user CA keys: %+v", keys)
	}

	write(t, filepath.Join(root, "etc/ssh/ssh_known_hosts"),
		"# hosts\n@cert-authority *.example.test "+line2+" ca\nhost.example.test "+line1+"\n@revoked *.old.test "+line1+"\n")
	hosts := openssh.ReadAuthorityKeys(root, "/etc/ssh/ssh_known_hosts", true)
	if len(hosts) != 1 || hosts[0].Hosts != "*.example.test" || hosts[0].Kind != "Ed25519" {
		t.Errorf("host authorities: %+v", hosts)
	}
	if got := openssh.ReadAuthorityKeys(root, "/etc/ssh/missing_known_hosts", true); got != nil {
		t.Errorf("a missing known hosts file is normal: %+v", got)
	}
	if got := openssh.ReadAuthorityKeys(root, "/etc/ssh/missing_ca.pub", false); len(got) != 1 || !strings.Contains(got[0].Note, "could not read") {
		t.Errorf("a missing user CA file is worth saying: %+v", got)
	}
}
