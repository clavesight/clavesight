package policyinfo

// Info says which security policy classified a report. Every kind of report
// (server, client and host) carries one.
type Info struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source"`
}
