package oraclereport

// This file defines the shape of the Oracle Net scan results. The
// structures here are turned straight into JSON: the `json:"..."` tags give
// each field its JSON name.

// Report is the result of checking one Oracle Net (TNS) listener on its
// plain, non-TLS port.
type Report struct {
	// ListenerDetected is true if the server answered like an Oracle
	// listener.
	ListenerDetected bool `json:"listener_detected"`

	// ListenerReply describes what the listener said, for example
	// "refused the connection (error 12514: unknown service), as expected".
	ListenerReply string `json:"listener_reply"`

	// ListenerVersion is the version the listener announced, if any.
	// Most current listeners hide it.
	ListenerVersion string `json:"listener_version,omitempty"`

	// Encryption says what protects connections on this port. Without a
	// valid service name the scanner cannot tell Native Network Encryption
	// from no encryption at all, so it says "either". Filled in only when
	// a listener is detected.
	Encryption string `json:"encryption,omitempty"`

	// Primitives are the building blocks of that encryption, and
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
