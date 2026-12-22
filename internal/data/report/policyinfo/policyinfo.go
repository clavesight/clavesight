package policyinfo

// Info says which security policy classified a report. Every kind of report
// (server, client and host) carries one.
type Info struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source"`

	// DoNotTrust lists the post-quantum algorithms the policy file says not
	// to trust, which makes the readiness answers stricter than Clavesight's
	// own. Empty for a policy that leaves them alone.
	DoNotTrust []Untrusted `json:"do_not_trust"`
}

// Untrusted is one post-quantum algorithm, or a family of them, that a
// policy file says not to trust.
type Untrusted struct {
	// Name is a family ("lattice"), an algorithm ("ML-KEM") or one size of it
	// ("ML-KEM-768").
	Name string `json:"name"`
	// Reason is the policy file's own.
	Reason string `json:"reason"`
}
