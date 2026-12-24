package signingkeys_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/signingkeys"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func TestSigningKeys(t *testing.T) {
	root := t.TempDir()
	keyring, err := os.ReadFile("testdata/rsa-with-subkeys.gpg")
	if err != nil {
		t.Fatal(err)
	}
	expired, _ := os.ReadFile("testdata/expired-and-revoked.asc")
	for path, data := range map[string][]byte{
		"usr/share/keyrings/vendor.gpg":         keyring,
		"etc/apt/trusted.gpg.d/vendor-copy.gpg": keyring, // the same key, also global
		"etc/apt/trusted.gpg.d/old.asc":         expired,
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(root, path), data, 0o644)
	}
	keyrings := []signingkeys.Keyring{
		{Manager: "apt", Path: "/usr/share/keyrings/vendor.gpg", Repositories: []string{"https://vendor.example/apt stable"}},
		{Manager: "apt", Path: "/usr/share/keyrings/missing.gpg", Repositories: []string{"https://gone.example/apt stable"}},
		{Manager: "apt", Path: "/etc/apt/trusted.gpg.d/old.asc", AllRepositories: true},
		{Manager: "apt", Path: "/etc/apt/trusted.gpg.d/vendor-copy.gpg", AllRepositories: true},
		{Manager: "pkg", Path: "/usr/share/keys/pkg/trusted/pkg.freebsd.org.2013102301", Fingerprint: "b0170035"},
	}
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	report := &hostreport.Report{SigningKeys: signingkeys.SigningKeysFrom(root, keyrings, now)}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	byID := map[string]signingreport.Key{}
	for _, k := range report.SigningKeys {
		id := k.Fingerprint
		if id == "" {
			id = k.TrustedBy[0].File
		}
		byID[id[max(0, len(id)-16):]] = k
	}
	if len(report.SigningKeys) != 6 {
		t.Errorf("keys: %+v", report.SigningKeys)
	}
	signing := func(k signingreport.Key) string {
		return class(report, signingreport.PartSigningKey, signingreport.KeyItem(k, certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)))
	}
	primary := byID["FE235FDF012D0207"]
	if primary.Algorithm != "RSA" || primary.Bits != 3072 || len(primary.TrustedBy) != 2 ||
		primary.TrustedBy[1].File != "/etc/apt/trusted.gpg.d/vendor-copy.gpg" || signing(primary) != policy.NonCompliant {
		t.Errorf("primary key: %+v", primary)
	}
	if sub := byID["7FCA1369BB2BDF22"]; !sub.Subkey || signing(sub) != policy.NonCompliant {
		t.Errorf("subkey: %+v", sub)
	}
	if old := byID["2464E11C97D41334"]; !old.Expired || signing(old) != "" {
		t.Errorf("expired key: %+v", old)
	}
	if revoked := byID["47C7D0B5A6E5FF57"]; !revoked.Revoked || signing(revoked) != "" {
		t.Errorf("revoked key: %+v", revoked)
	}
	if missing := byID["ings/missing.gpg"]; !strings.Contains(missing.NotRead, "missing") {
		t.Errorf("missing keyring: %+v", missing)
	}
	if pkg := byID["b0170035"]; pkg.Algorithm != "" || !strings.Contains(pkg.NotRead, "fingerprint") {
		t.Errorf("pkg key: %+v", pkg)
	}
	// Quantum-vulnerable signing keys are a finding, with the reason that
	// only their publisher can replace them, and counted in one line for each
	// package manager rather than listed. The expired and revoked keys are
	// not judged, so the primary key and its subkey are the two.
	found := []string{}
	for _, line := range report.Verdicts.NonCompliant {
		if strings.Contains(line, "package-signing keys") || strings.Contains(line, "Package signing key") {
			found = append(found, line)
		}
	}
	if len(found) != 1 || found[0] != "2 package-signing keys (apt) (quantum-vulnerable, and only the publisher can replace the key)" {
		t.Errorf("signing key findings, want one count of 2: %v", found)
	}
}

// efiList writes one EFI signature list (see signingkeys/efi.go).
func efiList(kind [16]byte, entries ...[]byte) []byte {
	size := 16 + len(entries[0])
	list := append([]byte{}, kind[:]...)
	list = binary.LittleEndian.AppendUint32(list, uint32(28+size*len(entries)))
	list = binary.LittleEndian.AppendUint32(list, 0)
	list = binary.LittleEndian.AppendUint32(list, uint32(size))
	for _, entry := range entries {
		list = append(list, make([]byte, 16)...) // the owner
		list = append(list, entry...)
	}
	return list
}

func TestSecureBoot(t *testing.T) {
	x509Kind := [16]byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
	sha256Kind := [16]byte{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}
	rsaKind := [16]byte{0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6}

	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Microsoft Corporation UEFI CA 2011", Organization: []string{"Microsoft Corporation"}},
		NotBefore: now.AddDate(-15, 0, 0), NotAfter: now.AddDate(0, -6, 0)} // past its end date
	certificate, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	modulus := append([]byte{0x80}, make([]byte, 255)...) // a bare RSA-2048 key

	read := &signingkeys.SecureBoot{State: "on", Variables: map[string][]byte{
		"PK":  efiList(rsaKind, modulus),
		"db":  append(efiList(x509Kind, certificate), efiList(sha256Kind, make([]byte, 32))...),
		"dbx": append(efiList(sha256Kind, make([]byte, 32), make([]byte, 32)), efiList(x509Kind, certificate)...),
	}}
	report := &hostreport.Report{SecureBoot: signingkeys.SecureBootFrom(read, now)}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)
	s := report.SecureBoot
	if s.State != "on" || len(s.Keys) != 2 || s.AllowedHashes != 1 || s.RefusedHashes != 2 || s.RefusedCertificates != 1 {
		t.Fatalf("secure boot: %+v", s)
	}
	pk, db := s.Keys[0], s.Keys[1]
	boot := func(k signingreport.SecureBootKey) string {
		return class(report, signingreport.PartSecureBootKey, signingreport.SecureBootItem(k.Variable, k.SHA256Fingerprint))
	}
	if pk.Variable != "PK" || pk.Kind != "RSA-2048" || pk.PublicKey.Bits != 2048 || boot(pk) != policy.NonCompliant {
		t.Errorf("PK: %+v %+v", pk, pk.PublicKey)
	}
	if !strings.Contains(s.Note, "without their 2023 replacements") {
		t.Errorf("a 2011 Microsoft certificate alone should be noted: %q", s.Note)
	}
	if db.Variable != "db" || !db.PastNotAfter || db.PublicKey.Curve != "P-256" || boot(db) != policy.NonCompliant {
		t.Errorf("db: %+v %+v", db, db.PublicKey)
	}

	if got := signingkeys.SecureBootFrom(&signingkeys.SecureBoot{NotUEFI: true}, now); got.State != "not UEFI" || len(got.Keys) != 0 {
		t.Errorf("BIOS: %+v", got)
	}
}

func TestKernelKeysReport(t *testing.T) {
	read := &signingkeys.KernelKeys{Release: "6.12.0", Settings: true, ModuleSigning: true, Hash: "sha1",
		Lockdown: "integrity", Refused: 3, Keys: []signingkeys.KernelKey{
			{Keyring: ".builtin_trusted_keys", Name: "Distribution kernel signing key", Algorithm: "RSA"},
			{Keyring: ".builtin_trusted_keys", Name: "Old key", Algorithm: "ECDSA", Curve: "P-192"},
			{Keyring: ".secondary_trusted_keys", Name: "Post-quantum key", Algorithm: "ML-DSA-65"},
		}}
	report := &hostreport.Report{KernelKeys: signingkeys.KernelKeysReport(read)}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)
	k := report.KernelKeys
	if k.ModuleSignatures != "required" || k.RequiredBy != "lockdown (integrity)" || k.Hash != "SHA-1" ||
		class(report, signingreport.PartKernelHash, k.Hash) != policy.NonCompliant || k.Refused != 3 {
		t.Errorf("report: %+v", k)
	}
	if k.Keys[1].Bits != 192 {
		t.Errorf("a curve gives the size: %+v", k.Keys[1])
	}
	for i, want := range []string{policy.NonCompliant, policy.NonCompliant, policy.Compliant} {
		key := k.Keys[i]
		text := certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
		got := class(report, signingreport.PartKernelKey, signingreport.KernelKeyItem(key.Keyring, key.Name, text))
		if got != want {
			t.Errorf("key %d (%s %d): %s, want %s", i, key.Algorithm, key.Bits, got, want)
		}
	}

	for _, c := range []struct {
		read *signingkeys.KernelKeys
		want string
	}{
		{&signingkeys.KernelKeys{Settings: true, ModuleSigning: true}, "checked, not required"},
		{&signingkeys.KernelKeys{Settings: true, ModuleSigning: true, Forced: true, SigEnforce: true}, "required"},
		{&signingkeys.KernelKeys{Settings: true, ModuleSigning: true, SigEnforce: true}, "required"},
		{&signingkeys.KernelKeys{Settings: true}, "not checked"},
		{&signingkeys.KernelKeys{}, "not known"},
	} {
		if got := signingkeys.KernelKeysReport(c.read).ModuleSignatures; got != c.want {
			t.Errorf("%+v: got %q, want %q", c.read, got, c.want)
		}
	}
	if got := signingkeys.KernelKeysReport(&signingkeys.KernelKeys{Forced: true, SigEnforce: true, Settings: true}).RequiredBy; got != "the kernel's build (CONFIG_MODULE_SIG_FORCE)" {
		t.Errorf("required by: %q", got)
	}
	for in, want := range map[string]string{"sha512": "SHA-512", "sha256": "SHA-256", "sha3-256": "SHA3-256", "sha1": "SHA-1"} {
		if got := signingkeys.HashName(in); got != want {
			t.Errorf("signingkeys.HashName(%q) = %q", in, got)
		}
	}
}

// class is the policy's classification of one item.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}
