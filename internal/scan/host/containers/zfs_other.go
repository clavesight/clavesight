//go:build !linux

package containers

// MountFolder starts the names of the folders containers are mounted in.
const MountFolder = "clavesight-mount-"

// Mounted is a container mounted for the scan.
type Mounted struct {
	Dataset
	Folder string
}

// MountStopped does nothing: Incus runs only on Linux.
func MountStopped() (mounted []Mounted, failed []string, release func()) {
	return nil, nil, func() {}
}
