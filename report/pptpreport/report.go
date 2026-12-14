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
	// Classification and Reason are filled in from the security policy.
	Primitives     []string `json:"primitives"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`

	// Compliant summarises everything the security policy classified as
	// recommended or acceptable, grouped in the same way as NonCompliant.
	Compliant []string `json:"compliant"`
	// NonCompliant summarises everything classified as non-compliant by
	// the security policy; NotCoveredByPolicy lists anything the policy
	// does not cover.
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`
}
