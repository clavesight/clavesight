package vpn

// This file is the VPN software: which IPsec programs the machine has, and
// whether each can do ML-KEM at all. It is the second source of the "VPN"
// answer beside the settings (collect.go), as an SSH client's version is for
// the SSH answer beside its ssh_config.
//
// The software is judged by its version alone, so a machine whose software
// cannot do ML-KEM is not ready whatever its connections say, and one with
// the software but no connection yet is told that it is not ready for one.
//
//   - strongSwan has ML-KEM from 6.0.0, the release that added the
//     additional key exchanges of RFC 9370 and the ml plugin.
//   - Libreswan has it from 5.4, but 5.4 and 5.4.1 let a peer skip an
//     additional key exchange (CVE-2026-115846, fixed in 5.4.2), and in FIPS
//     mode it refuses ML-KEM altogether.
//   - WireGuard has no such software to judge: it is X25519 always, and
//     what matters is each tunnel's pre-shared key (the settings).

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// software is one IPsec program: its name, the package it comes in, and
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
	libreswanSoftware = software{"Libreswan", "libreswan",
		[]string{"/usr/libexec/ipsec/pluto", "/usr/lib/ipsec/pluto", "/usr/local/libexec/ipsec/pluto"}}
	strongSwanSoftware = software{"strongSwan", "strongswan",
		[]string{"/usr/lib/ipsec/starter", "/usr/lib/ipsec/charon", "/usr/libexec/ipsec/starter",
			"/usr/libexec/ipsec/charon", "/usr/local/libexec/ipsec/starter", "/usr/local/libexec/ipsec/charon",
			"/usr/libexec/strongswan/starter", "/usr/libexec/strongswan/charon", // Red Hat's (AlmaLinux 10, strongSwan 6.0.6)
			"/usr/sbin/charon-systemd"}}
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

// collectSoftware records each IPsec program found, by its file or its
// package. Nothing is recorded on Windows, where neither is looked for.
func collectSoftware(report *hostreport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	for _, s := range []software{libreswanSoftware, strongSwanSoftware} {
		program := s.program(root)
		version, installed := packageVersion(report, s.pkg)
		if program == "" && !installed {
			continue
		}
		report.VPNSoftware = append(report.VPNSoftware, vpnreport.Program{Name: s.name, Version: version, Program: program})
	}
}

// packageVersion gives the software's own version from its package ("5.4.2"
// from the package version "5.4.2-1.el10_3", "4.12" from FreeBSD's
// "4.12_4"), and whether the package was found. The version is "" if
// there is no package.
func packageVersion(report *hostreport.Report, name string) (string, bool) {
	for _, p := range report.Packages {
		if p.Name != name {
			continue
		}
		version := p.Version
		if _, after, epoch := strings.Cut(version, ":"); epoch {
			version = after
		}
		for _, mark := range []string{"-", "_", "+", "~"} { // the distribution's own release
			version, _, _ = strings.Cut(version, mark)
		}
		return version, true
	}
	return "", false
}

// hasMLKEM says whether a version of the IPsec software has ML-KEM.
func hasMLKEM(name, version string) bool {
	return catalogue.Of(catalogue.Evidence{Name: name, Version: version}).Can(catalogue.MLKEM)
}

// softwareParts are the "VPN" parts of the software found: can it do ML-KEM?
func softwareParts(report *hostreport.Report) []subject.StackPart {
	fips := report.FIPSMode.IsYes()
	parts := []subject.StackPart{}
	for _, program := range report.VPNSoftware {
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: readinessProtocol, Path: program.Program, Name: program.Name, Version: program.Version,
			What:    softwarereport.VersionText(program.Name, program.Version),
			RestsOn: catalogue.KEMsOf(catalogue.MLKEM)}, File: program.Program}
		switch {
		case !vercmp.Readable(program.Version):
			part.NotKnown("version not known")
		case !hasMLKEM(program.Name, program.Version):
			part.NotReady(program.Name + " has ML-KEM only from " + catalogue.Since(program.Name, catalogue.MLKEM))
		case program.Name == "Libreswan" && vercmp.Before(program.Version, 5, 4, 2):
			part.NotReady("this Libreswan lets a peer skip an additional key exchange (CVE-2026-115846, fixed in 5.4.2)")
		case program.Name == "Libreswan" && fips:
			part.NotReady("in FIPS mode Libreswan refuses ML-KEM")
		default:
			part.Ready("supports ML-KEM")
		}
		parts = append(parts, part)
	}
	return parts
}
