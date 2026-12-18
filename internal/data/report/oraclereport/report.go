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
	Primitives []string `json:"primitives"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}
