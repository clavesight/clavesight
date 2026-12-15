//go:build linux || darwin || freebsd

package sysconfig

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestNamedPipesDoNotStopTheScan puts named pipes where system settings are
// read from. Nothing ever writes to them, so opening one would wait for ever.
func TestNamedPipesDoNotStopTheScan(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"etc/ssh/sshd_config", "etc/sysconfig/sshd", "etc/ssl/openssl.cnf", policyStateFile, fipsFile} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Skip("cannot make a named pipe here:", err)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		ReadSSHDConfig(root, "/etc/ssh/sshd_config")
		SSHCryptoPolicyOptOut(root)
		ReadOpenSSLConfig(root, "/etc/ssl")
		ReadCryptoPolicy(root)
		ReadFIPS(root)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading the system settings waited on a named pipe")
	}
}
