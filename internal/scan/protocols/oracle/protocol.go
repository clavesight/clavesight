package oracle

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// Scanning scans a server for the subject of the same name (package subject/oracle), which
// judges and draws what is found. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// Scan fills in the report's Oracle part.
func (Scanning) Scan(report *netreport.Server, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.Oracle = s.Scan()
}
