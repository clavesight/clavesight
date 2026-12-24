package signingkeys_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/signingkeys"
)

// put writes a file under root, with its folders.
func put(t *testing.T, root, path string, data []byte) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCollect reads a folder laid out as a machine with all three package
// managers, which no machine has, but each is read on its own.
func TestCollect(t *testing.T) {
	keyring, err := os.ReadFile("testdata/rsa-with-subkeys.gpg")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)

	root := t.TempDir()
	put(t, root, "etc/apt/sources.list", []byte("deb [signed-by=/k/a.gpg] https://a.example/ x main\n"+
		"deb [trusted=yes signed-by=/k/broken.gpg] https://b.example/ x main\n"))
	put(t, root, "k/a.gpg", keyring)
	put(t, root, "k/broken.gpg", []byte("not a keyring"))
	put(t, root, "etc/yum.repos.d/r.repo", []byte("[r]\ngpgkey=file:///k/a.gpg\n[r-unchecked]\ngpgcheck=0\n"))
	put(t, root, "etc/pkg/p.conf", []byte("p: { signature_type: pubkey, pubkey: /k/p.pub }\nbad: { signature_type: pubkey, pubkey: /k/broken.gpg }\n"+
		"f: { signature_type: fingerprints, fingerprints: \"/k/f-${VERSION_MAJOR}\" }\np-unchecked: { url: x }\n"))
	put(t, root, "k/p.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	put(t, root, "k/f-15/trusted/one", []byte("fingerprint: \"abcd\"\n"))

	report := &hostreport.Report{ScanStarted: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
		UnsignedRepositories: []string{"already there"}}
	report.Machine.OSVersion = "15.1-RELEASE"
	signingkeys.Collector{}.Collect(report, root, nil)

	got := []string{}
	for _, k := range report.SigningKeys {
		what := k.Algorithm
		if k.NotRead != "" {
			what, _, _ = strings.Cut(k.NotRead, ":")
		}
		got = append(got, k.Manager+" "+what+" "+k.TrustedBy[0].File+" "+strings.Join(k.TrustedBy[0].Repositories, ","))
	}
	want := []string{
		"apt RSA /k/a.gpg https://a.example/ x", "apt RSA /k/a.gpg https://a.example/ x",
		"apt not read /k/broken.gpg https://b.example/ x",
		"rpm RSA /k/a.gpg r", "rpm RSA /k/a.gpg r",
		"pkg not read /k/broken.gpg bad",
		"pkg only its SHA-256 fingerprint is kept on the machine; the repository sends the key itself /k/f-15/trusted/one f",
		"pkg RSA /k/p.pub p",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := strings.Join(report.UnsignedRepositories, ", "); got != "already there, https://b.example/ x, r-unchecked, p-unchecked" {
		t.Errorf("not checked: %s", got)
	}
	if report.KernelKeys != nil || report.SecureBoot != nil {
		t.Error("neither is read for a system that is not known")
	}
	if last := report.SigningKeys[len(report.SigningKeys)-1]; last.Bits != 2048 {
		t.Errorf("pkg's key: %+v", last)
	}
}

// Two copies of a key, one from before its owner renewed it.
func TestRenewedKey(t *testing.T) {
	keyring, err := os.ReadFile("testdata/many-kinds.gpg")
	if err != nil {
		t.Fatal(err)
	}
	all, err := signingkeys.ReadKeyring(keyring)
	if err != nil {
		t.Fatal(err)
	}
	var expires time.Time
	for _, k := range all {
		if !k.Expires.IsZero() && !k.Revoked {
			expires = k.Expires
		}
	}
	if expires.IsZero() {
		t.Fatal("no key in the test file expires")
	}
	root := t.TempDir()
	put(t, root, "k/one.gpg", keyring)
	keyrings := []signingkeys.Keyring{{Manager: "apt", Path: "/k/one.gpg"}, {Manager: "apt", Path: "/k/one.gpg"}}
	for _, test := range []struct {
		now     time.Time
		expired bool
	}{{expires.Add(-time.Hour), false}, {expires, false}, {expires.Add(time.Hour), true}} {
		for _, k := range signingkeys.SigningKeysFrom(root, keyrings, test.now) {
			if k.Expires.Equal(expires) && (k.Expired != test.expired || len(k.TrustedBy) != 2) {
				t.Errorf("at %v: %+v", test.now, k)
			}
		}
	}
}

func TestMicrosoftReplacements(t *testing.T) {
	key := func(name, organisation string) signingreport.SecureBootKey {
		return signingreport.SecureBootKey{Subject: "CN=" + name + ",O=" + organisation + ",C=US"}
	}
	const microsoft = "Microsoft Corporation"
	old, renewed := key("Microsoft Windows Production PCA 2011", microsoft), key("Windows UEFI CA 2023", microsoft)
	for what, test := range map[string]struct {
		keys []signingreport.SecureBootKey
		want bool
	}{
		"only the old":            {[]signingreport.SecureBootKey{old}, true},
		"both":                    {[]signingreport.SecureBootKey{old, renewed}, false},
		"both, the new one first": {[]signingreport.SecureBootKey{renewed, old}, false},
		"only the new":            {[]signingreport.SecureBootKey{renewed}, false},
		"neither":                 {nil, false},
		"another company's":       {[]signingreport.SecureBootKey{key("Maker CA 2011", "Maker")}, false},
		"new from another":        {[]signingreport.SecureBootKey{old, key("Maker CA 2023", "Maker")}, true},
	} {
		if got := signingkeys.Missing2023(test.keys); got != test.want {
			t.Errorf("%s: %v", what, got)
		}
	}
}
