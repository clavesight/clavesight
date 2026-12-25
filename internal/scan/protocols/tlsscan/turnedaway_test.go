package tlsscan

import (
	"crypto/tls"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
)

// limitingServer hangs up without a word on the connections "refuse" picks, by
// their number (from 1) and the time since the last one, as a FortiGate does
// when they come too quickly.
func limitingServer(t *testing.T, config *tls.Config, refuse func(number int, gap time.Duration) bool) string {
	t.Helper()
	var lock sync.Mutex
	number, last := 0, time.Now()
	return alteredServer(t, nil, func(conn net.Conn) net.Conn {
		lock.Lock()
		number++
		turnAway := refuse(number, time.Since(last))
		last = time.Now()
		lock.Unlock()
		if turnAway {
			_, _ = io.ReadAtLeast(conn, make([]byte, 4096), 5)
			return conn
		}
		_ = tls.Server(conn, config).Handshake()
		return conn
	})
}

// shortWaits makes the waits of a scan that is turned away short.
func shortWaits(t *testing.T) {
	usual := turnedAwayWaits
	t.Cleanup(func() { turnedAwayWaits = usual })
	turnedAwayWaits = []time.Duration{150 * time.Millisecond, 160 * time.Millisecond, 170 * time.Millisecond}
}

func scanLocal(address string) (*Scanner, []string, string) {
	s := &Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}
	report := s.Scan()
	names := groupNames(report.KeyExchange.TLS13Groups)
	slices.Sort(names)
	return s, names, strings.Join(append(report.Problems, report.Notes...), "\n")
}

// A server that hangs up on quick connections is scanned as fully as one that
// does not, wherever in the scan it starts: at the very first connection, in
// the lists, or at the ordinary connection near the end.
func TestTurnedAwayForBeingQuick(t *testing.T) {
	shortWaits(t)
	config := testServerConfig(t)
	config.MinVersion = tls.VersionTLS13 // fewer connections
	_, want, words := scanLocal(limitingServer(t, config, func(int, time.Duration) bool { return false }))
	if len(want) < 4 || strings.Contains(words, "slowed down") {
		t.Fatalf("without a limit: %q, %s", want, words)
	}
	for _, from := range []int{1, 8, 14} {
		t.Run(strconv.Itoa(from), func(t *testing.T) {
			t.Parallel()
			s, got, words := scanLocal(limitingServer(t, config, func(number int, gap time.Duration) bool {
				return number >= from && gap < 100*time.Millisecond
			}))
			if !slices.Equal(got, want) || !strings.Contains(words, "slowed down") || len(s.incomplete) != 0 || len(s.problems) != 0 {
				t.Errorf("groups %q, want %q; %v\n%s", got, want, s.incomplete, words)
			}
		})
	}
}

// If it never answers again the scan stops and says so, and the group it
// answered with first is not lost: the list would look post-quantum only.
func TestTurnedAwayForGood(t *testing.T) {
	shortWaits(t)
	config := testServerConfig(t)
	config.MinVersion = tls.VersionTLS13
	s, groups, words := scanLocal(limitingServer(t, config, func(number int, _ time.Duration) bool { return number > 9 }))
	if !strings.Contains(words, "SCAN STOPPED EARLY") || !slices.Contains(s.incomplete, coverage.Blocked) {
		t.Errorf("%v\n%s", s.incomplete, words)
	}
	if !slices.ContainsFunc(groups, func(name string) bool { return !strings.Contains(name, "MLKEM") }) {
		t.Errorf("only post-quantum groups: %q", groups)
	}
}

// A server that refuses by hanging up is known for it after one check, and is
// not said to turn us away.
func TestHangingUpIsARefusal(t *testing.T) {
	shortWaits(t)
	address := alteredServer(t, testServerConfig(t), func(conn net.Conn) net.Conn { return resetsForAlert{conn} })
	s, groups, words := scanLocal(address)
	if !s.refusesByHangingUp || s.turnedAway || s.pace != 0 || strings.Contains(words, "slowed down") || len(s.incomplete) != 0 || len(groups) < 4 {
		t.Errorf("hangs up %v, turned away %v, pace %v, %v, groups %q\n%s", s.refusesByHangingUp, s.turnedAway, s.pace, s.incomplete, groups, words)
	}
}

// One that hangs up on everything may be turning us away: the report says so.
func TestHangingUpOnEverything(t *testing.T) {
	shortWaits(t)
	_, _, words := scanLocal(limitingServer(t, nil, func(int, time.Duration) bool { return true }))
	if !strings.Contains(words, "scan it again in a few minutes") || strings.Contains(words, "slowed down") {
		t.Error(words)
	}
}

// A firewall that starts dropping connections: the scan stops after two timeouts,
// and does not wait for one at every offer. The answer is not "no".
func TestCutOffBySilence(t *testing.T) {
	t.Parallel()
	address := limitingServer(t, testServerConfig(t), func(int, time.Duration) bool { return false })
	for _, after := range []int{1, 6, 12} {
		made, silent := 0, 0
		s := &Scanner{Host: "localhost", Timeout: 2 * time.Second, Dial: func() (net.Conn, error) {
			if made++; made <= after {
				return net.Dial("tcp", address)
			}
			silent++
			return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
		}}
		report := s.Scan()
		if silent != 2 || !hasProblem(report, "SCAN STOPPED EARLY") || !slices.Contains(report.Incomplete, coverage.Blocked) {
			t.Errorf("after %d: %d timeouts, problems %q, incomplete %v", after, silent, report.Problems, report.Incomplete)
		}
		if got := tlsanswer.Answer(judgement.Trust{}, report); got.Answer == hostreport.ReadyNo {
			t.Errorf("after %d: %+v", after, got)
		}
	}
}

// A server that never answers a connection: two tries, and the report says so. One
// that refuses the first connection at once is not waited for.
func TestUnreachable(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		err  error
		says string
	}{
		{"silent", os.ErrDeadlineExceeded, "no connection to the server could be made"},
		{"refused", syscall.ECONNREFUSED, "connection failed during scan"},
	} {
		tries, started := 0, time.Now()
		s := &Scanner{Host: "localhost", Timeout: 2 * time.Second, Dial: func() (net.Conn, error) {
			tries++
			return nil, &net.OpError{Op: "dial", Err: c.err}
		}}
		report := s.Scan()
		if c.name == "silent" && (tries != 2 || len(report.Problems) != 1) {
			t.Errorf("%s: %d tries, problems %q", c.name, tries, report.Problems)
		}
		if took := time.Since(started); took > 900*time.Millisecond {
			t.Errorf("%s: took %v", c.name, took)
		}
		if !hasProblem(report, c.says) || hasProblem(report, "STOPPED EARLY") || !slices.Contains(report.Incomplete, coverage.ConnectionFailed) || !slices.Contains(report.Incomplete, coverage.NoHandshake) {
			t.Errorf("%s: problems %q, incomplete %v", c.name, report.Problems, report.Incomplete)
		}
		if got := tlsanswer.Answer(judgement.Trust{}, report); got.Answer != hostreport.ReadyUnknown {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}
