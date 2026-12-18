package pptpreport

// This file defines the shape of the PPTP scan results. The structures here
// are turned straight into JSON: the `json:"..."` tags give each field its
// JSON name.

// Report is the result of checking one PPTP VPN server.
type Report struct {
	// ServerDetected is true if the server answered like a PPTP server.
	ServerDetected bool `json:"server_detected"`

	// ServerReply describes what the server said, for example "accepted
	// the control connection".
	ServerReply string `json:"server_reply"`

	// What the server says about itself in its reply. Any of these may be
	// empty; servers often leave them blank.
	ProtocolVersion  string `json:"protocol_version,omitempty"`
	HostName         string `json:"host_name,omitempty"`
	Vendor           string `json:"vendor,omitempty"`
	FirmwareRevision string `json:"firmware_revision,omitempty"`

	// Security describes the cryptography PPTP uses. Filled in only when
	// a server is detected.
	Security string `json:"security,omitempty"`

	// Primitives are the building blocks of that security, and
	Primitives []string `json:"primitives"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}
