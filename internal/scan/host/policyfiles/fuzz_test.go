package policyfiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
)

// FuzzPolicyFiles reads the same bytes as each file of a crypto policy.
func FuzzPolicyFiles(f *testing.F) {
	f.Add([]byte("DEFAULT:PQ\n"))
	f.Add([]byte("Groups = *X25519MLKEM768:-ffdhe2048\nTLS.MinProtocol = TLSv1.2\n"))
	f.Add([]byte("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-gcm@openssh.com\n"))
	f.Add([]byte("[overrides]\nsecure-sig = ecdsa-secp256r1-sha256\nenabled-curve = x25519\nlibrary allow=curve25519:sha256 disable=md5\n"))
	f.Add([]byte("includedir /etc/krb5.conf.d/\n[libdefaults]\npermitted_enctypes = aes256-cts-hmac-sha384-192 rc4-hmac\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		root := t.TempDir()
		for _, file := range []string{cryptopolicyreport.StateFile, OpenSSLFile, SSHServerFile, GnuTLSFile, NSSFile, LibsshFile, SSHClientFile, kerberosSettings, kerberosLink} {
			full := filepath.Join(root, file)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = Read(root)
	})
}
