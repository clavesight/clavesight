package subject

// The policy's names for the protocols a subject classifies something for,
// which pick the rules of the policy file's "algorithms" part. The policy
// uses the same ones; they are here so that a subject needs no import of
// package policy.
const (
	ProtocolTLS = "tls"
	ProtocolSSH = "ssh"
	ProtocolIKE = "ike"
	ProtocolVNC = "vnc"
	// ProtocolHost is for what "clavesight host" finds on a machine, such
	// as a library by its name.
	ProtocolHost = "host"
)
