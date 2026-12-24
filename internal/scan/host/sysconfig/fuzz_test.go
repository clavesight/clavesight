package sysconfig

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzSettingsText reads the same bytes as each of the settings files: sshd's,
// ssh's, openssl.cnf and the kernel's FIPS switch.
func FuzzSettingsText(f *testing.F) {
	f.Add([]byte("Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms +mlkem768x25519-sha256\nMatch User a\n Ciphers aes256-ctr\n"))
	f.Add([]byte("Host *.example\n  KexAlgorithms=-curve25519-sha256\nInclude config\n"))
	f.Add([]byte("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = d\n[d]\nGroups = x25519\n.include /etc/pki/tls/openssl.cnf\n"))
	f.Add([]byte(".pragma includedir:/etc/ssl\n.include openssl.cnf\n.include /etc/ssl\n[a]\nb::Groups = \\\nx25519\n"))
	f.Add([]byte("1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root := t.TempDir()
		for _, file := range []string{"etc/ssh/sshd_config", "etc/ssh/ssh_config", "etc/ssl/openssl.cnf", fipsFile} {
			full := filepath.Join(root, file)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		ReadSSHDConfig(root, "/etc/ssh/sshd_config")
		ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
		_, _ = ReadOpenSSLConfig(root, "/etc/ssl")
		ReadFIPS(root)
	})
}
