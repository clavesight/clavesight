package sshreport

// The parts of an SSH report the policy judges (see package judgement).
// The item is the algorithm's name, or for a key its SHA-256 fingerprint.
const (
	// A server's report and a client's.
	PartKeyExchange      = "key_exchange"
	PartHostKeyAlgorithm = "host_key_algorithm"
	PartEncryption       = "encryption"
	PartMAC              = "mac"

	// A server's report: its host keys, and the key of the certificate
	// authority that signed a host certificate (its
	// signing_key_sha256_fingerprint).
	PartHostKey   = "host_key"
	PartHostCAKey = "host_ca_key"
)
