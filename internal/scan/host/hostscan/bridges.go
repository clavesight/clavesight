package hostscan

// This file tells which network interfaces are networks inside the machine,
// for containers and virtual machines: Docker's docker0 (172.17.0.1),
// libvirt's virbr0, Hyper-V's internal switches and the like. Many machines
// use the same addresses on them, and no other machine can reach them, so
// the environment CBOM must not link a server to a host by such an address
// unless it was scanned from that host.
//
// A bridge that includes a real network card (a virtual machine host's
// br0) carries the machine's own network address, so it is not one of
// these.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// internalInterface says whether an interface is a network inside the
// machine. sys is the folder of Linux's list of interfaces,
// /sys/class/net, used on Linux only.
func internalInterface(goos, sys, name string) bool {
	lower := strings.ToLower(name)
	// VirtualBox and VMware host-only and NAT networks, on any system.
	if strings.HasPrefix(lower, "vboxnet") || strings.HasPrefix(lower, "vmnet") ||
		strings.Contains(lower, "vmware network adapter") || strings.Contains(lower, "virtualbox host-only") {
		return true
	}
	switch goos {
	case "windows":
		// Hyper-V's own switches. An "external" switch is also called
		// "vEthernet (...)" but carries the machine's real address, so
		// only the built-in internal ones are named.
		return strings.HasPrefix(lower, "vethernet (default switch") ||
			strings.HasPrefix(lower, "vethernet (wsl") || strings.HasPrefix(lower, "vethernet (nat")
	case "linux":
		if _, err := os.Stat(filepath.Join(sys, name, "bridge")); err != nil {
			return false // not a bridge
		}
		members, _ := os.ReadDir(filepath.Join(sys, name, "brif"))
		for _, member := range members {
			if hasNetworkCard(sys, member.Name(), 0) {
				return false
			}
		}
		return true
	}
	return false
}

// hasNetworkCard says whether an interface is a real network card, or is
// built on one (a bond or VLAN, which lists what is under it as lower_*).
func hasNetworkCard(sys, name string, depth int) bool {
	if _, err := os.Stat(filepath.Join(sys, name, "device")); err == nil {
		return true
	}
	if depth > 4 {
		return false
	}
	lower, _ := filepath.Glob(filepath.Join(sys, name, "lower_*"))
	for _, path := range lower {
		if hasNetworkCard(sys, strings.TrimPrefix(filepath.Base(path), "lower_"), depth+1) {
			return true
		}
	}
	return false
}

// isInternal is internalInterface for this machine.
func isInternal(name string) bool {
	return internalInterface(runtime.GOOS, "/sys/class/net", name)
}
