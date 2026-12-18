package machineid

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/results"
)

func TestThisMachine(t *testing.T) {
	if o := ThisMachine("  lab-vm-3 "); o != (results.Origin{Name: "lab-vm-3", ID: "lab-vm-3", IDSource: results.IDFromOption}) {
		t.Errorf("chosen name: %+v", o)
	}
	// Whatever this machine is, it should be found by one of the ways, and
	// the ID should be a 16-character hash, not the raw value.
	o := ThisMachine("")
	if len(o.ID) != 16 || o.IDSource == "" {
		t.Errorf("this machine: %+v", o)
	}
	if hashID("ABC") != hashID(" abc\n") {
		t.Error("hashID should ignore case and spaces")
	}
}
