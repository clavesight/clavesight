package disk

import (
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/disk/diskcrypt"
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
	Collector{}.Collect(report, t.TempDir(), nil)
	if report.DiskEncryption != nil {
		t.Errorf("got %+v", report.DiskEncryption)
	}
}

func TestAddZFS(t *testing.T) {
	report, result := &hostreport.Report{}, diskcrypt.Result{Unreadable: 1}
	addZFS(report, &result, []diskcrypt.Volume{{Device: "tank/a", Format: "ZFS", Cipher: "aes-256-gcm", SameKey: []string{"tank/a/b"}}}, nil)
	addZFS(report, &result, nil, fs.ErrPermission)
	addZFS(report, &result, nil, errors.New("internal error"))
	record(report, result, nil)
	disks := report.DiskEncryption
	if disks.DisksNotReadable != 2 || len(report.Problems) != 1 || len(disks.Volumes) != 1 {
		t.Fatalf("got %+v, problems %q", disks, report.Problems)
	}
	if v := disks.Volumes[0]; v.Algorithm != "AES-256-GCM" || v.KeyBits != 256 || len(v.SameKey) != 1 {
		t.Errorf("got %+v", v)
	}
}
