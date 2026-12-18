package netreport

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"time"
)

// Client is the result of one client connection. Normally exactly one of
// TLS, SSH and IKE is filled in. If the client could not be read at all (for
// example it sent something that is neither TLS nor SSH), neither is, and
// Problems says why.
//
// For a STARTTLS client, Protocol is "tls", StartTLS names the plain-text
// protocol (such as "smtp"), and StartTLSTranscript shows what each side
// said before TLS started.
type Client struct {
	// Mode is always "client", so JSON readers can tell these reports
	// from server scans.
	Mode               string                  `json:"mode"`
	ListeningOn        string                  `json:"listening_on"`
	Client             ClientAddress           `json:"client"`
	Protocol           string                  `json:"protocol,omitempty"`
	StartTLS           string                  `json:"starttls,omitempty"`
	ProtocolDetection  string                  `json:"protocol_detection"`
	ConnectedAt        time.Time               `json:"connected_at"`
	StartTLSTranscript []string                `json:"starttls_transcript,omitempty"`
	TLS                *tlsreport.ClientReport `json:"tls,omitempty"`
	SSH                *sshreport.ClientReport `json:"ssh,omitempty"`
	IKE                *ikereport.ClientReport `json:"ike,omitempty"`
	Problems           []string                `json:"problems"`

	// Verdicts is what the policy says about this report (see
	// ClientVerdicts).
	Verdicts *ClientVerdicts `json:"verdicts,omitempty"`
}

// ClientAddress says where a connection came from.
type ClientAddress struct {
	IPAddress string      `json:"ip_address"`
	Port      scalar.Port `json:"port"`
}
