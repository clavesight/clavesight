package scanner

// Leaving a MySQL or MariaDB server alone.
//
// These servers count the connections from an address that end before a
// login, and block the address after max_connect_errors of them (see
// starttls/mysql.go). A TLS scan makes dozens, so it must not be made on a
// database. A database can sit behind a program that is known to speak TLS
// (a proxy such as HAProxy or Envoy, or a container's published port on a
// port usually used for TLS), so the program's name is not enough. A MySQL
// server speaks first, with a greeting no other server sends, so one
// connection to listen is enough to tell. That connection is itself counted
// once by the database, instead of the dozens a scan would make.

import (
	"errors"
	"time"

	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// ErrMySQLLeftAlone is returned, instead of a scan, when Options.StopAtMySQL
// is set and the server greeted as MySQL or MariaDB.
var ErrMySQLLeftAlone = errors.New("the server is MySQL or MariaDB, which block an address after broken-off connections, so the port was not probed further")

// greetingWait is how long to wait for a server's greeting: they arrive
// almost at once, so the full timeout is not needed. A server that greets
// later is found by retryOnLateGreeting.
func greetingWait(timeout time.Duration) time.Duration {
	if timeout < 2*time.Second {
		return timeout
	}
	return 2 * time.Second
}

// stopAtMySQL connects, listens for a greeting and returns ErrMySQLLeftAlone
// if it is MySQL's. A server that cannot be connected to, or that says
// nothing (a TLS server waits for the client), gives nil: the scan goes on
// and reports that itself.
func stopAtMySQL(via connect.Way, address string, timeout time.Duration) error {
	conn, err := connect.Dial(via, "tcp", address, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if conn.SetReadDeadline(time.Now().Add(greetingWait(timeout))) != nil {
		return nil
	}
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	if found, _ := starttls.LooksLikeMySQL(buffer[:n]); found {
		return ErrMySQLLeftAlone
	}
	return nil
}
