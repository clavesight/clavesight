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
	if filepath.ToSlash(config.Path) != "/etc/pki/tls/openssl.cnf" || !config.UsesCryptoPolicy ||
		strings.Join(config.Includes, ",") != "/etc/pki/tls/openssl.d,/etc/crypto-policies/back-ends/opensslcnf.config" {
		t.Errorf("includes: %+v", config)
	}
	if strings.Join(config.Providers, ",") != "default,legacy" {
		t.Errorf("providers: %v", config.Providers)
	}
	if strings.Join(SettingTexts(config.Settings), ",") != "MinProtocol = TLSv1.3" {
		t.Errorf("settings: %v", config.Settings)
	}
	if config, err := ReadOpenSSLConfig(root, "/nowhere"); config != nil || err != nil {
		t.Errorf("missing file: %v %v", config, err)
	}
}
