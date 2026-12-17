package hostreport

// This file holds what the scan saw on the machine that the post-quantum
// readiness answer needs, beyond the rest of the report. Only the machine
// itself can tell these; the answer is worked out from the report alone,
// when it is scanned and again when a saved result is read, so that a
// better rule reaches old results too.

// ReadinessFacts is nil in results saved by earlier versions, which kept
// the answer instead (PQReadiness).
type ReadinessFacts struct {
	// Files says which running programs used each library, program and
	// Java installation of the report. A file not listed had none; if
	// the programs could not be read at all, Report.Running is nil.
	Files []FileUse `json:"file_use"`

	// Images are the container images, and containers with files of
	// their own, each of which gets its own answer.
	Images []ContainerImage `json:"images,omitempty"`
}

// FileUse is who used one file (for a Java installation, any file in it).
type FileUse struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"`
	Ports    []int    `json:"ports,omitempty"`     // the TCP ports the programs listen on
	UDPPorts []int    `json:"udp_ports,omitempty"` // the UDP ports they receive on
}

// ContainerImage is one image's layer folders, the bottom one first.
type ContainerImage struct {
	Name   string   `json:"name"`
	Layers []string `json:"layers"`

	// Hidden are the report's files in these layers that a container
	// made from the image would not see: a later layer replaces or
	// deletes them.
	Hidden []string `json:"hidden,omitempty"`
}
