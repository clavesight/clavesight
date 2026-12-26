package disk

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

func TestPaths(t *testing.T) {
	report := &hostreport.Report{DiskEncryption: &diskreport.Encryption{Volumes: []diskreport.Volume{{Device: "/dev/sda3"}}}}
	if got := (Subject{}).Paths(report); !reflect.DeepEqual(got, []string{"/dev/sda3"}) {
		t.Errorf("paths: %q", got)
	}
	if got := (Subject{}).Paths(&hostreport.Report{}); len(got) != 0 {
		t.Errorf("paths of nothing: %q", got)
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
		"encrypts nothing": {diskreport.Volume{Algorithm: diskreport.NotEncrypted, Primitives: []string{"NULL-cipher"}, Unlock: []diskreport.UnlockMethod{method("passphrase", "", scalar.No)}},
			hostreport.ReadyNo, "its cipher is `NULL`"},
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
