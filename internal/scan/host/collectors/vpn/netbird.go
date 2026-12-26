package vpn

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// NetBird's ML-KEM is off until it is switched on, by an environment variable of its
// service or by "netbird up --enable-pq-mlkem", which is saved. The variable wins over what
// was saved (client/internal/pqkem/env.go in NetBird's source). Only the variable is read:
// the file with the saved setting holds the machine's private keys.
const netBirdMLKEM = "NB_ENABLE_PQ_MLKEM"

// StartSettings asks NetBird for the variable.
func (Collector) StartSettings() []processreport.StartSetting {
	return []processreport.StartSetting{{Name: netBirdMLKEM, Variables: []string{netBirdMLKEM},
		UsedBy: func(program processreport.Program) bool { return program.Name == "netbird" },
		Value:  func(start processreport.Start) string { return onOrOff(start.Variables[netBirdMLKEM]) }}}
}

// onOrOff reads the value as NetBird does. It gives "" for one that NetBird does not know, as
// that leaves the saved setting to decide.
func onOrOff(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case vpnreport.On, vpnreport.Off:
		return value
	}
	on, err := strconv.ParseBool(value)
	switch {
	case err != nil:
		return ""
	case on:
		return vpnreport.On
	}
	return vpnreport.Off
}

// MarkStarted notes what the running NetBird was given. If several were given different
// values, none is taken.
func (Collector) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	at := slices.IndexFunc(report.VPNSoftware, func(p vpnreport.Program) bool { return p.Name == netBird.name })
	if at < 0 {
		return nil
	}
	values, unread := []string{}, false
	for _, process := range started.Processes() {
		if process.FileName() != "netbird" {
			continue
		}
		unread = unread || process.EnvironmentUnread
		if value := process.Settings[netBirdMLKEM]; value != "" && !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	if unread {
		return []string{"`" + netBirdMLKEM + "`"}
	}
	if len(values) == 1 {
		report.VPNSoftware[at].MLKEMSetting = values[0]
	}
	return nil
}
