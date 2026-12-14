package hostreport

// AuthorizedKeys sums up the keys that can log in to an SSH server.
type AuthorizedKeys struct {
	// Files is AuthorizedKeysFile as in force (sshd's default if not
	// set); Command an AuthorizedKeysCommand, which is never run, so the
	// keys it gives are not known.
	Files   string `json:"files"`
	Command string `json:"command,omitempty"`

	// Users counts the users with at least one key, Keys the keys.
	Users int `json:"users"`
	Keys  int `json:"keys"`
	// Kinds counts the keys by kind, users not named.
	Kinds []AuthorizedKeyKind `json:"kinds,omitempty"`
	// Poor lists the keys the policy rejects for a reason other than
	// being quantum-vulnerable, by user, file and kind.
	Poor []PoorAuthorizedKeys `json:"poor,omitempty"`
	// Authorities are the lines that trust a certificate authority.
	Authorities []AuthorizedAuthority `json:"authorities,omitempty"`
	// NotRead counts the users whose files could not be read (most
	// often: not run as root, as home folders are private).
	NotRead int `json:"not_read,omitempty"`
}

// AuthorizedKeyKind is how many keys there are of one kind.
type AuthorizedKeyKind struct {
	Key       string `json:"key"` // "RSA 3072 bits", "Ed25519"
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`
	Count     int    `json:"count"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// PoorAuthorizedKeys is one user's poor keys of one kind in one file.
type PoorAuthorizedKeys struct {
	User      string `json:"user"`
	File      string `json:"file"`
	Lines     []int  `json:"lines"`
	Key       string `json:"key"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// AuthorizedAuthority is a "cert-authority" line: the user lets in
// anyone with a certificate this authority signed. Classified as a root.
type AuthorizedAuthority struct {
	User      string `json:"user"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Key       string `json:"key"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}
