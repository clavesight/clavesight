//go:build !linux

package containers

// Running is one running container (found on Linux only).
type Running struct {
	Name  string
	Pid   int
	Root  string
	Layer string
}

// FindRunning finds nothing on this system.
func FindRunning() []Running { return nil }
