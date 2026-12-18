//go:build !linux

package containers

// MountStopped does nothing: Incus runs only on Linux.
func MountStopped() (mounted []Mounted, failed []string, release func()) {
	return nil, nil, func() {}
}
