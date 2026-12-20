package connect

// Connections made from inside another network namespace: a container's.
//
// A socket belongs for good to the network namespace of the thread that
// made it, and can then be used from any thread. So only the making has to
// happen inside: a thread enters the namespace (setns), makes the socket
// and starts the connection, and hands the connection back.
//
// That thread is never used again. Go shares threads among goroutines, and
// a thread left in a container's network would make some later, unrelated
// connection from there. The goroutine therefore locks itself to its thread
// and ends without unlocking, which makes Go end the thread with it. (Go
// also never starts a new thread from a locked one, so none inherits the
// namespace.) A thread is made for each connection: a scan makes hundreds,
// and a thread costs far less than the handshake that follows.
//
// Only the network is entered, not the container's files, processes or
// user: nothing of the container's is run or read.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Namespace is the Way that connects from inside one network namespace.
// Close it when the scan is over.
type Namespace struct {
	// fd is the open namespace file. Holding it open keeps the namespace
	// itself, so the scan cannot end up in another if the process ends and
	// its number is given to a new one.
	fd int

	// ours is true if it is the namespace this program runs in already.
	ours bool
}

// OpenNamespace opens the network namespace named by path
// ("/proc/<pid>/ns/net" for the one a process is in), and checks that it
// can be entered: that needs root. If it is the namespace this program is
// in already (a container that uses the machine's network), nothing is
// entered and IsOurs says so.
func OpenNamespace(path string) (*Namespace, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	n := &Namespace{fd: fd}
	// This thread's, not "/proc/self", which is the first thread's: the
	// two differ only if some thread has changed its own, but this is the
	// one that an ordinary connection made from here would use.
	n.ours, err = sameFile(fd, "/proc/thread-self/ns/net")
	if err == nil && !n.ours {
		// Found out now, once, and not at every connection.
		err = n.inside(func() error { return nil })
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return n, nil
}

// sameFile says whether the open file fd and the file at path are the same
// one (two names of one namespace are).
func sameFile(fd int, path string) (bool, error) {
	var first, second unix.Stat_t
	if err := unix.Fstat(fd, &first); err != nil {
		return false, err
	}
	if err := unix.Stat(path, &second); err != nil {
		return false, fmt.Errorf("reading %s: %w", path, err)
	}
	return first.Dev == second.Dev && first.Ino == second.Ino, nil
}

// IsOurs says whether the namespace is the one this program runs in, so
// that its addresses are this machine's own.
func (n *Namespace) IsOurs() bool { return n.ours }

// Close lets go of the namespace. No connection may be opened afterwards;
// those already open are not affected.
func (n *Namespace) Close() error { return unix.Close(n.fd) }

// inside runs work on a new thread that has entered the namespace, waits
// for it and returns its error. The thread ends with it (see the top of
// this file). work must make its sockets itself, on the goroutine it is
// called on: one it starts would run on another thread, outside.
func (n *Namespace) inside(work func() error) error {
	if n.ours {
		return work()
	}
	done := make(chan error, 1)
	go func() {
		// Not unlocked, on purpose: the thread must end with this goroutine.
		runtime.LockOSThread()
		if err := unix.Setns(n.fd, unix.CLONE_NEWNET); err != nil {
			done <- fmt.Errorf("entering the network namespace: %w", err)
			return
		}
		done <- work()
	}()
	return <-done
}

// errNotAnAddress refuses a name. Looking one up would be done by other
// threads, outside the namespace, and by this machine's settings.
var errNotAnAddress = errors.New("only an IP address and port can be connected to inside a network namespace")

// Dial connects from inside the namespace. address must hold an IP address,
// not a name.
func (n *Namespace) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	// With one literal address, package net makes the socket on the
	// calling goroutine, which is what inside needs. (With a name it looks
	// it up, and may try several addresses, on others.)
	if _, err := netip.ParseAddrPort(address); err != nil {
		return nil, fmt.Errorf("%w: %q", errNotAnAddress, address)
	}
	var conn net.Conn
	err := n.inside(func() (err error) {
		conn, err = net.DialTimeout(network, address, timeout)
		return err
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ListenPacket opens a UDP socket inside the namespace.
func (n *Namespace) ListenPacket() (net.PacketConn, error) {
	var conn net.PacketConn
	err := n.inside(func() (err error) {
		conn, err = net.ListenPacket("udp", ":0")
		return err
	})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
