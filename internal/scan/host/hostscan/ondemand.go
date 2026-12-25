package hostscan

// Servers that something else starts when somebody connects. Until then only the
// starter runs, and it is the one that listens: systemd with Ubuntu's ssh.socket,
// macOS's launchd, or inetd. (Tried 2026-12-25: on Ubuntu no sshd runs between a
// start of the machine and the first login.)

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
)

// starters are the programs that start others for a connection.
var starters = []string{"systemd", "launchd", "inetd", "xinetd"}

// onDemand gives what a starter listens on for an OpenSSH server that is not running
// itself, by the server's program. Two servers with the same port both get it, as
// nothing says which of them is meant.
//
// The port is SSH's own, or one that sshd_config names. One that only a systemd
// socket names is known if that socket is switched on (see sysconfig.SSHDStarts).
func onDemand(report *hostreport.Report, processes []running.Process) map[string]running.Process {
	taken := []int{} // by an sshd that runs
	for _, process := range processes {
		if strings.HasPrefix(strings.ToLower(filepath.Base(process.Program)), "sshd") {
			taken = append(taken, process.Ports...)
		}
	}
	found := map[string]running.Process{}
	for _, server := range report.SSHServers {
		if server.Program == "" {
			continue
		}
		wanted := append([]int{22}, server.Ports...)
		for _, process := range processes {
			if !slices.Contains(starters, filepath.Base(process.Program)) {
				continue
			}
			ports := []int{}
			for _, port := range process.Ports {
				if slices.Contains(wanted, port) && !slices.Contains(taken, port) && !slices.Contains(ports, port) {
					ports = append(ports, port)
				}
			}
			if len(ports) > 0 {
				found[server.Program] = running.Process{Program: process.Program, Ports: ports}
			}
		}
	}
	return found
}
