package disk

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject/disk/diskcrypt"
)

// TestRecord checks how what was read becomes the report.
func TestRecord(t *testing.T) {
	report := &hostreport.Report{}
	record(report, diskcrypt.Result{Unreadable: 2, Volumes: []diskcrypt.Volume{{Device: "/dev/sda3", MappedAs: "/dev/mapper/root", Format: "LUKS2",
		Cipher: "aes-xts-plain64", KeyBits: 512, Unlock: []diskcrypt.Method{
			{Type: "passphrase", Detail: "argon2id"},
			{Type: "tang", PublicKey: true, Primitive: "P-521"},
			{Type: "other", Unknown: true},
			{Type: "tang", PublicKey: true, Primitive: "RC4 and a line of my own"}, // the header is not trusted
		}}}}, nil)
	disks := report.DiskEncryption
	if disks == nil || disks.DisksNotReadable != 2 || disks.NotChecked != "" || len(disks.Volumes) != 1 || len(report.Problems) != 0 {
		t.Fatalf("got %+v, problems %q", disks, report.Problems)
	}
	v := disks.Volumes[0]
	if v.Device != "/dev/sda3" || v.MappedAs != "/dev/mapper/root" || v.KeyBits != 512 || v.Algorithm == "" || len(v.Primitives) == 0 {
		t.Errorf("volume: %+v", v)
	}
	want := []diskreport.UnlockMethod{
		{Type: "passphrase", Detail: "argon2id", PublicKey: scalar.No},
		{Type: "tang", PublicKey: scalar.Yes, Primitives: []string{"P-521"}},
		{Type: "other", PublicKey: scalar.Unknown},
		{Type: "tang", PublicKey: scalar.Yes},
	}
	if !reflect.DeepEqual(v.Unlock, want) {
		t.Errorf("unlock: %+v", v.Unlock)
	}
	if got := (Subject{}).Paths(report); !reflect.DeepEqual(got, []string{"/dev/sda3"}) {
		t.Errorf("paths: %q", got)
	}
	if got := (Subject{}).Paths(&hostreport.Report{}); len(got) != 0 {
		t.Errorf("paths of nothing: %q", got)
	}
}

// TestRecordFailure: not being root is no problem of the scan's; anything else
// is.
func TestRecordFailure(t *testing.T) {
	for _, test := range []struct {
		err      error
		problems int
	}{{fmt.Errorf("wrapped: %w", diskcrypt.ErrNeedsAdministrator), 0}, {errors.New("the disk is on fire"), 1}} {
		report := &hostreport.Report{}
		record(report, diskcrypt.Result{}, test.err)
		if report.DiskEncryption.NotChecked != test.err.Error() || len(report.Problems) != test.problems {
			t.Errorf("%v: %+v, problems %q", test.err, report.DiskEncryption, report.Problems)
		}
	}
}

// TestNotARealMachine: a folder of sample files has no disks to look at.
func TestNotARealMachine(t *testing.T) {
	report := &hostreport.Report{}
	Subject{}.Collect(report, t.TempDir(), nil)
	if report.DiskEncryption != nil {
		t.Errorf("got %+v", report.DiskEncryption)
	}
}

func TestParts(t *testing.T) {
	method := func(kind, detail string, public scalar.Tri) diskreport.UnlockMethod {
		return diskreport.UnlockMethod{Type: kind, Detail: detail, PublicKey: public}
	}
	for name, test := range map[string]struct {
		volume      diskreport.Volume
		answer, why string
	}{
		"a passphrase": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("passphrase", "", scalar.No)}},
			hostreport.ReadyYes, "no unlock method uses public-key cryptography"},
		"two Tang servers": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("tang", "", scalar.Yes), method("tang", "", scalar.Yes), method("smart card", "", scalar.Yes)}},
			hostreport.ReadyNo, "can be unlocked using public-key cryptography: tang, smart card"},
		"not known": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("other", "a", scalar.Unknown), method("other", "a", scalar.Unknown), method("other", "b", scalar.Unknown)}},
			hostreport.ReadyUnknown, "a; b"},
		"known to be exposed, and more": {diskreport.Volume{Unlock: []diskreport.UnlockMethod{method("other", "a", scalar.Unknown), method("tang", "", scalar.Yes)}},
			hostreport.ReadyNo, "can be unlocked using public-key cryptography: tang"},
		"not read":     {diskreport.Volume{Unread: "locked"}, hostreport.ReadyUnknown, "locked"},
		"switched off": {diskreport.Volume{Unprotected: true, Unread: "locked"}, hostreport.ReadyNo, "protection is switched off"},
	} {
		test.volume.Format, test.volume.Device = "LUKS2", "/dev/sda3"
		parts := diskParts(&diskreport.Encryption{Volumes: []diskreport.Volume{test.volume}})
		if len(parts) != 1 || parts[0].PostQuantum != test.answer || !strings.HasPrefix(parts[0].Why, test.why) || parts[0].What != "LUKS2 volume" {
			t.Errorf("%s: %+v", name, parts)
		}
	}
	open := diskParts(&diskreport.Encryption{Volumes: []diskreport.Volume{{Format: "LUKS2", MappedAs: "root"}}})
	if open[0].What != "LUKS2 volume root" {
		t.Errorf("an open volume: %q", open[0].What)
	}
	if got := diskParts(&diskreport.Encryption{}); len(got) != 0 {
		t.Errorf("no volumes: %+v", got)
	}
	for _, d := range []*diskreport.Encryption{{NotChecked: "why"}, {DisksNotReadable: 2}} {
		if got := diskParts(d); len(got) != 1 || got[0].PostQuantum != hostreport.ReadyUnknown || got[0].Why == "" {
			t.Errorf("%+v: %+v", d, got)
		}
	}
}
