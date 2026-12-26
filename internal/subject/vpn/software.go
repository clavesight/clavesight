package vpn

// This file is the VPN software: whether each VPN program the machine has can
// do ML-KEM at all. It is the second source of the "VPN" answer beside the
// settings (answers.go), as an SSH client's version is for the SSH answer beside
// its ssh_config.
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
//   - Tailscale and NetBird build WireGuard's tunnels themselves, and have added
//     ML-KEM to it: Tailscale from 1.106, by itself between two devices that
//     have it, and NetBird from 0.85, if it is switched on: by NB_ENABLE_PQ_MLKEM, which is
//     read from a running one, or by a saved setting, which is not: its file holds the
//     machine's private keys too.
//   - WireGuard alone has no such software to judge: it is X25519 always, and
//     what matters is each tunnel's pre-shared key (the settings).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// LibreswanPackage is the name of the package that Libreswan comes in.
const LibreswanPackage = "libreswan"

// PackageVersion gives the software's own version from its package ("5.4.2"
// from the package version "5.4.2-1.el10_3", "4.12" from FreeBSD's
// "4.12_4"), and whether the package was found. The version is "" if
// there is no package.
//
// The report has a package beside the program that it brought, if the disk search recognised
// that, and only otherwise in the list of packages. Tailscale and NetBird are Go programs.
func PackageVersion(report *hostreport.Report, name string) (string, bool) {
	all := slices.Clone(report.Packages)
	for _, program := range report.GoPrograms {
		if program.Package != nil {
			all = append(all, *program.Package)
		}
	}
	for _, p := range all {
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

// hasMLKEM says whether a version of the VPN software has ML-KEM.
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
		case program.Name == "NetBird":
			switch program.MLKEMSetting {
			case vpnreport.On:
				part.Ready("its ML-KEM is switched on, and is used with every device that has it on too")
			case vpnreport.Off:
				part.NotReady("its ML-KEM is switched off (`NB_ENABLE_PQ_MLKEM`)")
			default:
				part.NotKnown("its ML-KEM is off unless switched on, with `NB_ENABLE_PQ_MLKEM=true` or `netbird up --enable-pq-mlkem`. " +
					"The first was not seen, and the second is not read, as that file holds private keys")
			}
		case program.Name == "Tailscale":
			part.Ready("uses ML-KEM with every device that has Tailscale " + catalogue.Since(program.Name, catalogue.MLKEM) + " or later")
		default:
			part.Ready("supports ML-KEM")
		}
		parts = append(parts, part)
	}
	return parts
}
