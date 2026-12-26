package ssh

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"bufio"
	"bytes"
	"io"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// Scanning scans a server for the subject of the same name (package subject/ssh), which
// judges and draws what is found. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// Scan fills in the report's SSH part.
func (Scanning) Scan(report *netreport.Server, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout}
	report.SSH = s.Scan()
}

// Listening reads the SSH clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.StreamListener = Listening{}

func (Listening) Name() string { return netreport.ProtocolSSH }

// StartedBy: an SSH client usually sends its banner at once (protocol.StreamListener).
func (Listening) StartedBy(first []byte) (detected string, yes bool) {
	return "detected from the client's banner (SSH)", bytes.HasPrefix(first, []byte("SSH-"))
}

// SilentPorts: none, as a silent client is taken to speak SSH on any port.
func (Listening) SilentPorts() []string { return nil }

// SilentReason: some SSH clients, such as PuTTY, wait for the server's
// banner first.
func (Listening) SilentReason() string {
	return "the client sent nothing at first, as SSH clients that wait for the server's banner do; use `--protocol` for other clients that wait for a greeting (smtp, imap, pop3, ftp, mysql)"
}

// ReadClient reads what the client offers (client.go).
func (Listening) ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer) {
	report.SSH = ScanClient(in, out)
	report.Introduced = report.SSH.ClientBanner
}
