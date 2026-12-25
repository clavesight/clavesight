package hostreport

import (
	"slices"
	"strings"
)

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
	Images []ContainerImage `json:"images"`
}

// FileUse is who used one file (for a Java installation, any file in it).
type FileUse struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"`
	Ports    []int    `json:"ports"`     // the TCP ports the programs listen on
	UDPPorts []int    `json:"udp_ports"` // the UDP ports they receive on

	// ProgramPorts says which of those ports each program listens on. Only
	// programs that listen are in it. Results saved by earlier versions
	// have none: they give only the ports of the programs together.
	ProgramPorts []ProgramPorts `json:"program_ports,omitempty"`
}

// ProgramPorts is what one program listens on.
type ProgramPorts struct {
	Program  string `json:"program"`
	Ports    []int  `json:"ports"`
	UDPPorts []int  `json:"udp_ports"`
}

// ContainerImage is one image's layer folders, the bottom one first.
type ContainerImage struct {
	Name   string   `json:"name"`
	Layers []string `json:"layers"`

	// Container is true for the files a container has of its own, over those
	// of its image. If none of them is TLS or SSH software it has nothing to
	// answer for.
	Container bool `json:"container"`

	// Hidden are the report's files in these layers that a container
	// made from the image would not see: a later layer replaces or
	// deletes them. A settings file that is there but not read, as nothing
	// leads to it any more, is among them (subject.Unused).
	Hidden []string `json:"hidden"`
}

// Holds says whether a container made from the image would see a file, which is given by
// its place on the machine.
func (i ContainerImage) Holds(file string) bool {
	return !slices.Contains(i.Hidden, file) &&
		slices.ContainsFunc(i.Layers, func(layer string) bool { return strings.HasPrefix(file, layer+"/") })
}
