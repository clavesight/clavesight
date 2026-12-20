//go:build !linux

package connect

// Network namespaces are Linux's. Elsewhere there is none to open, and the
// type exists only so that code which uses it builds everywhere.

import (
	"errors"
	"net"
	"time"
)

// Namespace is the Way that connects from inside one network namespace
// (Linux only).
type Namespace struct{}

// errNoNamespaces is why nothing here works.
var errNoNamespaces = errors.New("network namespaces are only on Linux")

// OpenNamespace always fails here.
func OpenNamespace(string) (*Namespace, error) { return nil, errNoNamespaces }

// IsOurs is false: no namespace was opened.
func (*Namespace) IsOurs() bool { return false }

// Close does nothing.
func (*Namespace) Close() error { return nil }

// Dial always fails here.
func (*Namespace) Dial(string, string, time.Duration) (net.Conn, error) {
	return nil, errNoNamespaces
}

// ListenPacket always fails here.
func (*Namespace) ListenPacket() (net.PacketConn, error) { return nil, errNoNamespaces }
