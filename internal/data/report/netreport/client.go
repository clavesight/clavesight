package netreport

import (
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// Client is the result of one client connection. Normally exactly one of
// TLS, SSH and IKE is filled in. If the client could not be read at all (for
// example it sent something that is neither TLS nor SSH), neither is, and
// Problems says why.
//
// For a STARTTLS client, Protocol is "tls", StartTLS names the plain-text
// protocol (such as "smtp"), and StartTLSTranscript shows what each side
// said before TLS started. A VNC client's Protocol is "vnc"; it has a transcript too, and a
// TLS part. A DTLS or OpenVPN client has a TLS part.
type Client struct {
	// Mode is always "client", so JSON readers can tell these reports
	// from server scans.
	Mode        string        `json:"mode"`
	ListeningOn string        `json:"listening_on"`
	Client      ClientAddress `json:"client"`
	Protocol    string        `json:"protocol,omitempty"`

	// Introduced is how the client introduced itself, in its own words (an
	// SSH client's banner), where its protocol has it do so. It tells
	// apart two programs at one address. The protocol's subject sets it.
	Introduced string `json:"introduced,omitempty"`

	StartTLS           string                  `json:"starttls,omitempty"`
	ProtocolDetection  string                  `json:"protocol_detection"`
	ConnectedAt        time.Time               `json:"connected_at"`
	StartTLSTranscript []string                `json:"starttls_transcript"`
	TLS                *tlsreport.ClientReport `json:"tls"`
	SSH                *sshreport.ClientReport `json:"ssh"`
	IKE                *ikereport.ClientReport `json:"ike"`
	Problems           []string                `json:"problems"`

	// Verdicts is what the policy says about this report (see
	// Server.Verdicts).
	Verdicts *judgement.Verdicts `json:"-"`

	// Trust says which algorithms count as post-quantum (see Server.Trust).
	Trust judgement.Trust `json:"-"`

	// Coverage says how much the scan covered. nil in results saved by
	// earlier versions.
	Coverage *coverage.Client `json:"coverage"`
}

// BeforeTLS names the protocol in which the client started, before it changed to TLS
// ("SMTP"), for the heading of StartTLSTranscript.
func (c *Client) BeforeTLS() string {
	if c.StartTLS != "" {
		return ProtocolLabel(c.StartTLS)
	}
	return ProtocolLabel(c.Protocol)
}

// ProtocolLabel is a protocol's name as people write it: "SMTP", "OpenVPN".
func ProtocolLabel(name string) string {
	if name == "openvpn" {
		return "OpenVPN"
	}
	return strings.ToUpper(name)
}

// ClientAddress says where a connection came from.
type ClientAddress struct {
	IPAddress string      `json:"ip_address"`
	Port      scalar.Port `json:"port"`
}
