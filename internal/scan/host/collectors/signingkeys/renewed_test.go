package signingkeys

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// A machine can hold a key twice, one copy from before its owner renewed it
// (gave it a later end date) or revoked it. It accepts the key if either copy
// is good, whichever is found first; a copy that is revoked stays so.
func TestTwoCopiesOfAKey(t *testing.T) {
	primary := append(v4Key(tagPublicKey, 27, make([]byte, 32)), newPacket(tagUserID, []byte("Name"))...)
	copyOf := func(s sig) []byte { return append(bytes.Clone(primary), s.packet()...) }
	old := copyOf(sig{kind: 0x13, day: 0, life: 100, flags: 2})
	renewed := copyOf(sig{kind: 0x13, day: 90, life: 900, flags: 2})
	oldRevoked := append(append(v4Key(tagPublicKey, 27, make([]byte, 32)), sig{kind: 0x20, flags: -1}.packet()...),
		append(newPacket(tagUserID, []byte("Name")), sig{kind: 0x13, life: 100, flags: 2}.packet()...)...)

	for _, test := range []struct {
		what             string
		first, second    []byte
		expired, revoked bool
		lifetime         int
	}{
		{"old, renewed", old, renewed, false, false, 900},
		{"renewed, old", renewed, old, false, false, 900},
		{"old twice", old, old, true, false, 100},
		{"renewed twice", renewed, renewed, false, false, 900},
		{"revoked, renewed", oldRevoked, renewed, true, true, 100},
	} {
		root := t.TempDir()
		write(t, root, "a.gpg", string(test.first))
		write(t, root, "b.gpg", string(test.second))
		keys := signingKeysFrom(root, []Keyring{{Manager: "apt", Path: "/a.gpg"}, {Manager: "apt", Path: "/b.gpg"}}, keyMade.AddDate(0, 0, 200))
		if len(keys) != 1 {
			t.Fatalf("%s: %+v", test.what, keys)
		}
		k := keys[0]
		if k.Expired != test.expired || k.Revoked != test.revoked || !k.Expires.Equal(keyMade.AddDate(0, 0, test.lifetime)) ||
			len(k.TrustedBy) != 2 || k.TrustedBy[0].File != "/a.gpg" || k.TrustedBy[1].File != "/b.gpg" {
			t.Errorf("%s: %+v", test.what, k)
		}
	}
}

// A keyring that is there but cannot be read is not said to be missing.
func TestUnreadableKeyring(t *testing.T) {
	root := t.TempDir()
	write(t, root, "folder/file", "") // a folder in the keyring's place
	keys := signingKeysFrom(root, []Keyring{{Manager: "apt", Path: "/folder"}, {Manager: "apt", Path: "/gone"}}, time.Now())
	if len(keys) != 2 || !strings.HasPrefix(keys[0].NotRead, "could not be read: ") || !strings.HasPrefix(keys[1].NotRead, "the file is missing") {
		t.Errorf("%+v", keys)
	}
}

func TestSecureBootReport(t *testing.T) {
	now := time.Now()
	der := testCertificate(t, "Test UEFI CA", now.AddDate(1, 0, 0))
	certificate, _ := x509.ParseCertificate(der)
	good := signatureList(x509GUID, microsoftGUID, der)
	damaged := signatureList(x509GUID, microsoftGUID, der[:len(der)-9])
	got := secureBootFrom(&SecureBoot{Problem: "a problem", Variables: map[string][]byte{
		"KEK": good, "db": append(damaged, 1, 2, 3), "MokListXRT": good}}, now)
	if got.State != "not read" || got.Note != "a problem; db could not be read fully: signature list cut short" ||
		got.RefusedCertificates != 1 || got.RefusedHashes != 0 || got.AllowedHashes != 0 || len(got.Keys) != 2 {
		t.Fatalf("%+v", got)
	}
	sum := sha256.Sum256(der)
	if k := got.Keys[0]; k.Variable != "KEK" || k.Owner != "Microsoft" || k.SHA256Fingerprint != hex.EncodeToString(sum[:]) || k.SerialNumber != "1" ||
		k.PastNotAfter || !k.NotBefore.Equal(certificate.NotBefore) || !k.NotAfter.Equal(certificate.NotAfter) || k.SignatureAlgorithm == "" || k.NotRead != "" {
		t.Errorf("KEK: %+v", k)
	}
	if k := got.Keys[1]; !strings.HasPrefix(k.NotRead, "the certificate could not be read: ") || k.PublicKey != nil {
		t.Errorf("a damaged certificate: %+v", k)
	}
	if got := secureBootFrom(&SecureBoot{NotUEFI: true}, now); !strings.Contains(got.Note, "BIOS") {
		t.Errorf("BIOS: %+v", got)
	}
	if secureBootFrom(nil, now) != nil || kernelKeysReport(nil) != nil {
		t.Error("nothing read is nothing reported")
	}
	if got := kernelKeysReport(&KernelKeys{Lockdown: "confidentiality"}).RequiredBy; got != "lockdown (confidentiality)" {
		t.Errorf("lockdown: %q", got)
	}
}

// The parts read only on some systems are asked for by the report's system.
func TestCollectOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads Linux's /proc and /sys, as files")
	}
	root := t.TempDir()
	write(t, root, "proc/sys/kernel/osrelease", "6.1\n")
	write(t, root, "sys/firmware/efi/efivars/SecureBoot-"+"8be4df61-93ca-11d2-aa0d-00e098032b8c", "\x07\x00\x00\x00\x01")
	report := &hostreport.Report{}
	report.Machine.OS = "linux"
	Collector{}.Collect(report, root, nil)
	if report.KernelKeys == nil || report.KernelKeys.Kernel != "6.1" || report.SecureBoot == nil || report.SecureBoot.State != "on" {
		t.Errorf("%+v, %+v", report.KernelKeys, report.SecureBoot)
	}
}
