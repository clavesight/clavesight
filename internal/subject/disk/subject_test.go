package disk_test

// Tests of the disk encryption as a subject, in an outside test package
// because they use the policy, which uses the list of subjects, which
// holds this subject.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/disk/diskcrypt"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// volume is a LUKS volume unlocked by a TPM-sealed key and a passphrase.
func volume() diskreport.Volume {
	algorithm, primitives := diskcrypt.CipherName("aes-xts-plain64", 512)
	return diskreport.Volume{
		Device: "/dev/sda3", Format: "LUKS2", Cipher: "aes-xts-plain64", KeyBits: 512,
		Algorithm: algorithm, Primitives: primitives,
		Unlock: []diskreport.UnlockMethod{
			{Type: "tpm2", PublicKey: scalar.Yes, Primitives: []string{"P-256"}},
			{Type: "passphrase", PublicKey: scalar.No},
		},
	}
}

// TestJudge checks the data cipher and the public-key unlock method are
// judged, with the names the policy uses for the protocol and the use (the
// disk package spells them out, since it cannot import the policy), and
// that a passphrase is not judged.
func TestJudge(t *testing.T) {
	report := &hostreport.Report{DiskEncryption: &diskreport.Encryption{Volumes: []diskreport.Volume{volume()}}}
	verdicts := policy.Default(list.All()).JudgeHost(report)

	if verdicts.Of(diskreport.PartDiskVolume, "/dev/sda3").Classification == "" {
		t.Errorf("the data cipher was not judged")
	}
	unlock := verdicts.Of(diskreport.PartDiskUnlock, diskreport.UnlockItem("/dev/sda3", "tpm2"))
	if unlock.Classification == "" {
		t.Errorf("the public-key unlock method was not judged")
	}
	if verdicts.Of(diskreport.PartDiskUnlock, diskreport.UnlockItem("/dev/sda3", "passphrase")).Classification != "" {
		t.Errorf("a passphrase was judged")
	}
	found := false
	for _, line := range append(append([]string{}, verdicts.NonCompliant...), verdicts.NotCovered...) {
		found = found || strings.Contains(line, "Disk unlock: tpm2 (/dev/sda3)")
	}
	if !found {
		t.Errorf("no summary line for the unlock method: %v %v", verdicts.NonCompliant, verdicts.NotCovered)
	}
}

// TestReadiness checks the machine's "data at rest" answer: a volume that
// public-key cryptography can unlock is not ready.
func TestReadiness(t *testing.T) {
	report := &hostreport.Report{DiskEncryption: &diskreport.Encryption{Volumes: []diskreport.Volume{volume()}}}
	if got := readiness.Assess(list.All(), report).Answer(hostreport.AnswerDisk); got != hostreport.ReadyNo {
		t.Errorf("data at rest = %q, want %q", got, hostreport.ReadyNo)
	}
}
