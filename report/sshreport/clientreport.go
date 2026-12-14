package sshreport

// ClientReport is the result of reading one SSH client's opening messages.
type ClientReport struct {
	// ClientBanner is the text line the client introduced itself with,
	// for example "SSH-2.0-OpenSSH_10.0". It usually names the software.
	ClientBanner string `json:"client_banner"`

	// KeyExchange lists the key exchange algorithms the client offers, in
	// its order of preference.
	KeyExchange []AlgorithmReport `json:"key_exchange"`

	// HostKeyAlgorithms lists the algorithms the client accepts for the
	// server's host key, in its order of preference.
	HostKeyAlgorithms []AlgorithmReport `json:"host_key_algorithms"`

	// ExtensionMarkers lists protocol features the client signals in its
	// key exchange list (these are not algorithms).
	ExtensionMarkers []AlgorithmReport `json:"extension_markers"`

	// Encryption, MAC and Compression list the ciphers, message
	// authentication codes and compression methods the client offers, in
	// its order of preference (see symmetric.go).
	Encryption  []AlgorithmReport `json:"encryption"`
	MAC         []AlgorithmReport `json:"mac"`
	Compression []AlgorithmReport `json:"compression"`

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
