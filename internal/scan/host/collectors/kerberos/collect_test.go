package kerberos

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/kerberosconf"
)

// The policy's own list is left to the policy, and a list with no type in it is left out.
func TestCollect(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for name, text := range map[string]string{
		"etc/krb5.conf":                   "includedir /etc/krb5.conf.d/\n[libdefaults]\ndefault_tkt_enctypes = DEFAULT -aes -camellia -des3\ndefault_tgs_enctypes = nonsense\n",
		"etc/krb5.conf.d/crypto-policies": "[libdefaults]\npermitted_enctypes = aes256-cts\n",
		"etc/krb5kdc/kdc.conf":            "[realms]\nA = {\nsupported_enctypes = aes256-sha2:normal\n}\n",
	} {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report := &hostreport.Report{}
	Collector{}.Collect(report, root, nil)
	if len(report.Kerberos) != 2 {
		t.Fatalf("got %+v", report.Kerberos)
	}
	login, keys := report.Kerberos[0], report.Kerberos[1]
	if login.Name != "default_tkt_enctypes" || len(login.Types) != 1 || login.Types[0].Name != "arcfour-hmac" || login.Types[0].Primitives[0] != "RC4" {
		t.Errorf("login: %+v", login)
	}
	if keys.Realm != "A" || len(keys.Types) != 1 || keys.Types[0].Name != "aes256-cts-hmac-sha384-192" {
		t.Errorf("keys: %+v", keys)
	}
	if login.Server || !keys.Server || login.Container != "" {
		t.Errorf("whose they are: %+v %+v", login, keys)
	}
	add(report, kerberosconf.Read(root), "Docker container kdc")
	if len(report.Kerberos) != 4 || report.Kerberos[3].Container != "Docker container kdc" {
		t.Errorf("a container's: %+v", report.Kerberos)
	}
}

// The settings of an image, and of a container that is not running: only those that are not
// its image's.
func TestImages(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const d, layers = "var/lib/docker/image/overlay2/", "var/lib/docker/overlay2/"
	const start = "[libdefaults]\npermitted_enctypes = "
	second := fmt.Sprintf("%x", sha256.Sum256([]byte("sha256:aaa sha256:bbb")))
	for name, text := range map[string]string{
		d + "repositories.json":                      `{"Repositories":{"kdc":{"kdc:1":"sha256:img"}}}`,
		d + "imagedb/content/sha256/img":             `{"rootfs":{"diff_ids":["sha256:aaa","sha256:bbb"]}}`,
		d + "layerdb/sha256/aaa/cache-id":            "base",
		d + "layerdb/sha256/" + second + "/cache-id": "top",
		d + "layerdb/sha256/" + second + "/parent":   "sha256:aaa",
		d + "layerdb/mounts/c1/mount-id":             "own",
		d + "layerdb/mounts/c1/parent":               "sha256:" + second,
		layers + "base/diff/etc/krb5.conf":           "includedir /etc/krb5.conf.d\n",
		layers + "base/diff/etc/krb5.conf.d/a":       start + "rc4\n",
		layers + "top/diff/etc/krb5.conf.d/a":        start + "aes256-cts\n",
		layers + "own/diff/etc/krb5kdc/kdc.conf":     "[realms]\nA = {\nmaster_key_type = aes128-cts\n}\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report := &hostreport.Report{}
	Collector{}.Collect(report, root, nil)
	got := ""
	for _, setting := range report.Kerberos {
		got += fmt.Sprintf("%s|%s|%s|%s\n", setting.Container, setting.Name, setting.File, setting.Types[0].Name)
	}
	const want = "Docker image kdc:1|permitted_enctypes|/etc/krb5.conf.d/a|aes256-cts-hmac-sha1-96\n" +
		"Docker container c1|master_key_type|/etc/krb5kdc/kdc.conf|aes128-cts-hmac-sha1-96\n"
	if got != want {
		t.Errorf("got:\n%s", got)
	}
}
