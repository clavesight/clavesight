package ssh

// This file collects the server's host keys.
//
// The KEXINIT message lists host key algorithms, but not the keys
// themselves. The key is only sent during the key exchange, so for each
// host key algorithm we start a real SSH connection using the
// golang.org/x/crypto/ssh library, insisting on that one algorithm. As soon
// as the server shows its key we note it and hang up. We never log in.

import (
	"errors"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/util/connect"
)

// errGotHostKey is how we stop a connection once we have the host key. It
// is not a real failure.
var errGotHostKey = errors.New("host key received")

// fetchHostKey connects using only the given host key algorithm and returns
// the key the server presents.
func fetchHostKey(via connect.Way, address string, algorithm string, timeout time.Duration) (ssh.PublicKey, error) {
	var hostKey ssh.PublicKey

	// Allow every key exchange, cipher and MAC the library has, even
	// weak ones, so that we can reach old servers too. We send nothing
	// secret over this connection.
	supported := ssh.SupportedAlgorithms()
	insecure := ssh.InsecureAlgorithms()

	config := &ssh.ClientConfig{
		User:              "clavesight",
		HostKeyAlgorithms: []string{algorithm},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			hostKey = key
			return errGotHostKey // stop here; see above
		},
		Timeout: timeout,
		Config: ssh.Config{
			KeyExchanges: append(supported.KeyExchanges, insecure.KeyExchanges...),
			Ciphers:      append(supported.Ciphers, insecure.Ciphers...),
			MACs:         append(supported.MACs, insecure.MACs...),
		},
	}

	conn, err := connect.Dial(via, "tcp", address, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// This always returns an error, because our HostKeyCallback stops
	// the connection. What matters is whether we got the key.
	_, _, _, err = ssh.NewClientConn(conn, address, config)
	if hostKey != nil {
		return hostKey, nil
	}
	return nil, err
}

// libraryHostKeyAlgorithms lists the host key algorithms the SSH library
// can use. We cannot fetch keys for any others.
func libraryHostKeyAlgorithms() []string {
	return append(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys...)
}
