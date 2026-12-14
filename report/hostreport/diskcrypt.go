package hostreport

// EncryptedVolume is one encrypted volume.
type EncryptedVolume struct {
	Device   string `json:"device"`
	MappedAs string `json:"mapped_as,omitempty"`
	Format   string `json:"format"`
	// Unprotected: the key is stored on the disk (protection off).
	Unprotected bool   `json:"unprotected,omitempty"`
	Cipher      string `json:"cipher,omitempty"`
	KeyBits     int    `json:"key_bits,omitempty"`

	// Algorithm names the data cipher by its real strength, for example
	// "AES-256-XTS" (XTS uses two keys, so its key is twice as long).
	Algorithm      string         `json:"algorithm,omitempty"`
	Primitives     []string       `json:"primitives,omitempty"`
	Classification string         `json:"classification,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Unlock         []UnlockMethod `json:"unlock"`
	Unread         string         `json:"unread,omitempty"`
}

// UnlockMethod is one way to open a volume.
type UnlockMethod struct {
	Type      string `json:"type"`
	Detail    string `json:"detail,omitempty"`
	PublicKey string `json:"public_key"` // "yes", "no" or "unknown"

	Primitives     []string `json:"primitives,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}
