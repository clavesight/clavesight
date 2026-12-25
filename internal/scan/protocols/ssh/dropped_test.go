package ssh

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// TestDropped: only a server ending a connection it had accepted counts.
func TestDropped(t *testing.T) {
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"closed":             {fmt.Errorf("reading: %w", io.EOF), true},
		"closed half way":    {io.ErrUnexpectedEOF, true},
		"reset while read":   {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		"reset while writes": {&net.OpError{Op: "write", Err: syscall.EPIPE}, true},
		"not listening":      {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, false},
		"no answer":          {&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, false},
		"something else":     {errors.New("no common algorithm"), false},
		"nothing":            {nil, false},
	} {
		if got := dropped(test.err); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestServerThatDropsLater: the lists come from the first connection, and the
// report says which host keys are missing and why.
func TestServerThatDropsLater(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for first := true; ; first = false {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if first {
				_, _ = conn.Write(append([]byte("SSH-2.0-test\r\n"), packet(append(
					kexInitWith("mlkem768x25519-sha256,diffie-hellman-group-exchange-sha256,ext-info-s", "ssh-ed25519,made-up-key",
						"aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""), 0, 0, 0, 0, 0))...))
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = io.Copy(io.Discard, conn) // until the scanner has read it all
			}
			conn.Close()
		}
	}()
	report := (&Scanner{Address: listener.Addr().String(), Timeout: 2 * time.Second}).Scan()
	if len(report.KeyExchange) != 2 || len(report.ExtensionMarkers) != 1 || len(report.HostKeyAlgorithms) != 2 || len(report.HostKeys) != 0 {
		t.Errorf("report %+v", report)
	}
	problems, notes := strings.Join(report.Problems, "\n"), strings.Join(report.Notes, "\n")
	for _, want := range []string{`"made-up-key" not fetched`, "dropped the connections made to fetch the host key for ssh-ed25519"} {
		if !strings.Contains(problems, want) {
			t.Errorf("no %q in %q", want, problems)
		}
	}
	if !strings.Contains(notes, "group size") || !slices.Equal(report.Incomplete, []string{coverage.HostKeyNotFetched}) {
		t.Errorf("notes %q, incomplete %v", notes, report.Incomplete)
	}
}

// silentAfterFirst lets the first connection through and times out every later one.
type silentAfterFirst struct {
	connecttest.Server
	tries int
}

func (s *silentAfterFirst) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	if s.tries++; s.tries > 1 {
		return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
	}
	return s.Server.Dial(network, address, timeout)
}

// TestServerThatGoesSilent: no more host keys are asked for after two timeouts, and
// those left out are named.
func TestServerThatGoesSilent(t *testing.T) {
	via := &silentAfterFirst{Server: connecttest.Server{Says: []string{
		hello("mlkem768x25519-sha256", "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519")}}}
	report := (&Scanner{Via: via}).Scan()
	if via.tries != 1+silentLimit || len(report.KeyExchange) != 1 {
		t.Errorf("%d connections, key exchange %v", via.tries, report.KeyExchange)
	}
	if !strings.Contains(strings.Join(report.Problems, "\n"), "the host key for ecdsa-sha2-nistp256, ssh-ed25519 was not asked for") || !slices.Contains(report.Incomplete, coverage.Blocked) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
}
