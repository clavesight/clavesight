package ssh

import (
	"bufio"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// hello is a server's opening with these key exchanges and host keys.
func hello(keyExchanges, hostKeys string) string {
	return "SSH-2.0-test\r\n" + string(packet(kexInitWith(keyExchanges, hostKeys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none")))
}

// TestReasonGiven: wherever a server's opening stops, the report says why. A
// server that hangs up may be refusing us, and one that cannot be reached is
// not, so only the first comes with that advice.
func TestReasonGiven(t *testing.T) {
	whole := hello("curve25519-sha256", "")
	check := func(name, want string, advice bool, server *connecttest.Server) {
		t.Helper()
		report := &netreport.Server{}
		Subject{}.Scan(report, subject.ScanTarget{Address: "made.up:22", Via: server})
		problems := strings.Join(report.SSH.Problems, "\n")
		if !strings.Contains(problems, want) || strings.Contains(problems, sshreport.RefusalAdvice) != advice {
			t.Errorf("%s: %q, want %q, advice %v", name, problems, want, advice)
		}
		if !slices.Equal(Subject{}.Incomplete(report), []string{coverage.NoHandshake}) {
			t.Errorf("%s: incomplete %q", name, report.SSH.Incomplete)
		}
	}
	check("cannot connect", connecttest.ErrDial.Error(), false, &connecttest.Server{})
	check("cannot send", connecttest.ErrWrite.Error(), false, &connecttest.Server{Says: []string{whole}, Writes: -1})
	for length := range len(whole) {
		check(whole[:length], "EOF", true, &connecttest.Server{Says: []string{whole[:length]}})
	}
	check("version 1", "only speaks SSH version 1", false, &connecttest.Server{Says: []string{"SSH-1.5-old\r\n" + whole}})
	check("not a banner", "a line was far too long", false, &connecttest.Server{Says: []string{strings.Repeat("x", 5000)}})
	for _, greeting := range []string{"Not allowed at this time\r\n", "Exceeded MaxStartups\r\n"} {
		check(greeting, "the server refused the connection", true, &connecttest.Server{Says: []string{greeting}})
	}
	if (Subject{}).Incomplete(&netreport.Server{}) != nil {
		t.Error("no SSH report, but incomplete")
	}
}

// TestOpenings: both banners of version 2 are read. A list the server leaves
// empty is empty in the report, and not missing.
func TestOpenings(t *testing.T) {
	for _, banner := range []string{"SSH-2.0-test", "SSH-1.99-test"} {
		server := &connecttest.Server{Says: []string{banner + "\r\n" + string(packet(kexInitWith("", "", "", "", "", "", "", "")))}}
		report := (&Scanner{Via: server}).Scan()
		if report.ServerBanner != banner || report.Problems == nil || len(report.Problems) != 0 || len(report.Incomplete) != 0 {
			t.Errorf("%s: %+v", banner, report)
		}
		for i, list := range [][]sshreport.AlgorithmReport{report.KeyExchange, report.HostKeyAlgorithms, report.ExtensionMarkers, report.Encryption, report.MAC, report.Compression} {
			if list == nil || len(list) != 0 {
				t.Errorf("%s: list %d is %v", banner, i, list)
			}
		}
		if len(report.Notes) != 1 { // nothing about group exchange, which it lacks
			t.Errorf("%s: notes %q", banner, report.Notes)
		}
		if conn := server.Conns[0]; !conn.Closed || conn.Deadline.IsZero() || server.Timeouts[0] != 5*time.Second || conn.Sent.String() != clientBanner {
			t.Errorf("%s: closed %v, timeouts %v, sent %q", banner, conn.Closed, server.Timeouts, conn.Sent.String())
		}
	}
	server := &connecttest.Server{}
	(&Scanner{Via: server, Timeout: time.Minute}).Scan()
	if server.Timeouts[0] != time.Minute {
		t.Errorf("timeout %v", server.Timeouts)
	}
}

// TestHostKeysNotFetched: each reason a key is missing is given.
func TestHostKeysNotFetched(t *testing.T) {
	for _, c := range []struct {
		name string
		says []string
		want string
	}{
		{"nothing in common", []string{hello("sntrup761x25519-sha512", "ssh-ed25519")}, `could not fetch host key for algorithm "ssh-ed25519": ssh: `},
		{"unknown algorithm", []string{hello("curve25519-sha256", "made-up")}, `host key for algorithm "made-up" not fetched`},
		{"dropped", []string{hello("curve25519-sha256", "ssh-ed25519"), ""}, "dropped the connections made to fetch the host key for ssh-ed25519"},
	} {
		report := (&Scanner{Via: &connecttest.Server{Says: c.says}}).Scan()
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], c.want) || !slices.Equal(report.Incomplete, []string{coverage.HostKeyNotFetched}) {
			t.Errorf("%s: %q, incomplete %q", c.name, report.Problems, report.Incomplete)
		}
	}
	s := &Scanner{}
	s.addProblem("a")
	s.addProblem("b")
	s.addProblem("a")
	if !slices.Equal(s.problems, []string{"a", "b"}) {
		t.Errorf("problems %q", s.problems)
	}
}

// TestKeyServesItsAlgorithm: a key names the first algorithm it is used for
// too.
func TestKeyServesItsAlgorithm(t *testing.T) {
	report := (&Scanner{Address: startTestServer(t), Timeout: 2 * time.Second}).Scan()
	for _, key := range report.HostKeys {
		want := map[string]string{"Ed25519": "ssh-ed25519", "ECDSA": "ecdsa-sha2-nistp256"}[key.Algorithm]
		if want != "" && !slices.Equal(key.UsedFor, []string{want}) {
			t.Errorf("%s used for %q", key.Algorithm, key.UsedFor)
		}
		if key.Algorithm == "RSA" && !slices.Contains(key.UsedFor, "rsa-sha2-256") {
			t.Errorf("RSA used for %q", key.UsedFor)
		}
	}
}

// TestClientRead: a client is named by its banner, and one that cannot be
// spoken to says so.
func TestClientRead(t *testing.T) {
	report := &netreport.Client{}
	if (ClientSubject{}).Problems(report) != nil {
		t.Error("problems without a report")
	}
	conn, _ := (&connecttest.Server{Says: []string{"SSH-2.0-OpenSSH_10.0\r\n"}}).Dial("", "", 0)
	ClientSubject{}.ReadClient(report, bufio.NewReader(conn), conn)
	if report.Introduced != "SSH-2.0-OpenSSH_10.0" || len(ClientSubject{}.Problems(report)) != 1 {
		t.Errorf("%q, problems %q", report.Introduced, report.SSH.Problems)
	}
	if got := (ClientSubject{}).Readiness(report).Service; got != "SSH OpenSSH_10.0" {
		t.Errorf("service %q", got)
	}

	conn, _ = (&connecttest.Server{Says: []string{hello("curve25519-sha256", "")}, Writes: -1}).Dial("", "", 0)
	if got := ScanClient(bufio.NewReader(conn), conn); len(got.Problems) != 1 || !strings.Contains(got.Problems[0], "could not send our banner") || got.ClientBanner != "" {
		t.Errorf("cannot send: %+v", got)
	}
}

// TestVersion: anything but a whole banner is taken for version 2.0.
func TestVersion(t *testing.T) {
	for banner, want := range map[string]string{
		"SSH-2.0-OpenSSH_10.0": "2.0", "SSH-1.99-Cisco-1.25": "1.99", "SSH-1.5": "1.5",
		"": "2.0", "SSH": "2.0", "SSH-": "2.0", "SSH--x": "2.0", "FTP-9-x": "2.0",
	} {
		if got := Version(banner); got != want {
			t.Errorf("%q: %q, want %q", banner, got, want)
		}
	}
}

// TestOneDirectionOnly: the CBOM says which way an algorithm is offered, if
// only one.
func TestOneDirectionOnly(t *testing.T) {
	both := sshreport.AlgorithmReport{Name: "x", Description: "words"}
	one := both
	one.Direction = directionClientToServer
	_, properties := SymmetricAssets([]sshreport.AlgorithmReport{both, one}, []sshreport.AlgorithmReport{both, one}, []sshreport.AlgorithmReport{both, one})
	want := []subject.Property{
		{Name: "clavesight:ssh-encryption-direction", Value: "x: client to server only"},
		{Name: "clavesight:ssh-mac-direction", Value: "x: client to server only"},
		{Name: "clavesight:ssh-compression", Value: "x: words"},
		{Name: "clavesight:ssh-compression", Value: "x: words (client to server only)"},
	}
	if !slices.Equal(properties, want) {
		t.Errorf("properties %q", properties)
	}
}
