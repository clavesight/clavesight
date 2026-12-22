package starttls

import (
	"bytes"
	"slices"
	"testing"
)

// TestPortsAsPublished has the ports IANA gives these services, by which one
// is recognised before it has said anything.
func TestPortsAsPublished(t *testing.T) {
	want := map[string][]int{SMTP: {25, 587}, IMAP: {143}, POP3: {110}, FTP: {21}, LDAP: {389, 3268}, RDP: {3389}, Postgres: {5432}, MySQL: {3306},
		MSSQL: {1433}, XMPP: {5222}, XMPPServer: {5269}, NNTP: {119}, Sieve: {4190}, IRC: {6667}, LMTP: {24}}
	for _, protocol := range protocols {
		if !slices.Equal(protocol.Ports, want[protocol.Name]) {
			t.Errorf("%s: ports %v, want %v", protocol.Name, protocol.Ports, want[protocol.Name])
		}
	}
}

// TestRDPRequestAsPublished: the request is the one of Microsoft's own
// example ([MS-RDPBCGR], section 4.1.1), without its cookie: a TPKT header
// with the whole length, an X.224 connection request with the length of what
// follows it, and a negotiation request of 8 bytes.
func TestRDPRequestAsPublished(t *testing.T) {
	request := rdpConnectionRequest
	if len(request) != 19 || !bytes.Equal(request[:4], []byte{3, 0, 0, byte(len(request))}) {
		t.Fatalf("the TPKT header: % x", request)
	}
	if int(request[4]) != len(request)-5 || request[5] != 0xE0 {
		t.Errorf("the X.224 header: % x", request[4:11])
	}
	if !bytes.Equal(request[11:], []byte{1, 0, 8, 0, 3, 0, 0, 0}) {
		t.Errorf("the negotiation request: % x", request[11:])
	}
}
