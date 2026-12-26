package vpn

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject/vpn"
)

// software is one VPN program: its name, the package it comes in, and
// the files whose presence says it is installed. The first that exists is
// the one a running program is looked for by.
type software struct {
	name     string
	pkg      string
	programs []string
}

// The programs whose presence also says who reads /etc/ipsec.conf, which
// both Libreswan and strongSwan's older setup use.
var (
	libreswan = software{"Libreswan", vpn.LibreswanPackage,
		[]string{"/usr/libexec/ipsec/pluto", "/usr/lib/ipsec/pluto", "/usr/local/libexec/ipsec/pluto"}}
	strongSwan = software{"strongSwan", "strongswan",
		[]string{"/usr/lib/ipsec/starter", "/usr/lib/ipsec/charon", "/usr/libexec/ipsec/starter",
			"/usr/libexec/ipsec/charon", "/usr/local/libexec/ipsec/starter", "/usr/local/libexec/ipsec/charon",
			"/usr/libexec/strongswan/starter", "/usr/libexec/strongswan/charon", // Red Hat's (AlmaLinux 10, strongSwan 6.0.6)
			"/usr/sbin/charon-systemd"}}
)

// The mesh VPNs that agree their keys by themselves.
var (
	tailscale = software{"Tailscale", "tailscale", []string{"/usr/sbin/tailscaled", "/usr/bin/tailscaled", "/usr/local/bin/tailscaled"}}
	netBird   = software{"NetBird", "netbird", []string{"/usr/bin/netbird", "/usr/local/bin/netbird"}}
)

// program gives the first of the software's files that exists under root,
// "" if none does.
func (s software) program(root string) string {
	for _, path := range s.programs {
		if _, err := os.Stat(filepath.Join(root, path)); err == nil {
			return path
		}
	}
	return ""
}

// collectSoftware records each VPN program found, by its file or its
// package. Nothing is recorded on Windows, where neither is looked for.
func collectSoftware(report *hostreport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	for _, s := range []software{libreswan, strongSwan, tailscale, netBird} {
		program := s.program(root)
		version, installed := vpn.PackageVersion(report, s.pkg)
		if program == "" && !installed {
			continue
		}
		report.VPNSoftware = append(report.VPNSoftware, vpnreport.Program{Name: s.name, Version: version, Program: program})
	}
}
