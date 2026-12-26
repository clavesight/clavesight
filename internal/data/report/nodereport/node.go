// Package nodereport is the part of a machine's report about Node.js programs.
package nodereport

// Program is a Node.js that is running with an option that holds its TLS back.
type Program struct {
	Path string `json:"path"` // the file of Node.js: in Container, its place there

	// Container names the running container that it is in ("Docker container
	// web"), "" for none.
	Container string `json:"container,omitempty"`

	// Option is the option, as Node.js spells it ("--tls-max-v1.2").
	Option string `json:"option"`

	// OnCommandLine says that it was given on the command line, and not in NODE_OPTIONS.
	OnCommandLine bool `json:"on_command_line"`
}
