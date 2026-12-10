package hostscan

import (
	"path/filepath"
	"testing"
)

func TestInternalInterface(t *testing.T) {
	sys := t.TempDir()
	for _, file := range []string{
		"docker0/bridge/id", "docker0/brif/veth1/x", "veth1/x",
		"br0/bridge/id", "br0/brif/eth0/x", "eth0/device/x",
		"br1/bridge/id", "br1/brif/bond0.5/x", "bond0.5/lower_eth0/x",
	} {
		write(t, filepath.Join(sys, file), "")
	}
	for _, test := range []struct {
		goos, name string
		want       bool
	}{
		{"linux", "docker0", true},
		{"linux", "br0", false}, // holds a network card
		{"linux", "br1", false}, // a VLAN on one
		{"linux", "eth0", false},
		{"linux", "vboxnet0", true},
		{"windows", "vEthernet (Default Switch)", true},
		{"windows", "vEthernet (External)", false},
		{"windows", "VMware Network Adapter VMnet8", true},
		{"windows", "Ethernet", false},
	} {
		if got := internalInterface(test.goos, sys, test.name); got != test.want {
			t.Errorf("%s %s: %v", test.goos, test.name, got)
		}
	}
}
