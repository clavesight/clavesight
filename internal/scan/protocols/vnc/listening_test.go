package vnc

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// readFrom reads a client that sends the given bytes.
func readFrom(sent string) (report netreport.Client, answers []byte) {
	var out bytes.Buffer
	Listening{}.ReadClient(&report, bufio.NewReader(strings.NewReader(sent)), &out)
	return report, out.Bytes()
}

func TestVNCClientStartsTLS(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer client.Close()
		conn := &Scanner{}
		if types, _, err := conn.open(client); err != nil || len(types) != 1 {
			t.Errorf("types %v, %v", types, err)
			return
		}
		if _, err := client.Write([]byte{19}); err != nil {
			return
		}
		subtypes, err := veNCryptSubtypes(client)
		if err != nil || len(subtypes) != 6 {
			t.Errorf("subtypes %v, %v", subtypes, err)
			return
		}
		if err := pickSubtype(client, subtypes[0]); err != nil {
			t.Error(err)
		}
		_ = tls.Client(client, &tls.Config{InsecureSkipVerify: true}).Handshake() // refused
	}()
	var report netreport.Client
	Listening{}.ReadClient(&report, bufio.NewReader(server), server)
	if report.TLS == nil || len(report.TLS.Problems) != 0 || report.TLS.Groups[0].Name != "X25519MLKEM768" || len(report.Problems) != 0 {
		t.Fatalf("%+v %v", report.TLS, report.Problems)
	}
	if got := strings.Join(report.StartTLSTranscript, "; "); !strings.HasSuffix(got, "client: "+subtypeName(260)) || len(report.StartTLSTranscript) != 6 {
		t.Errorf("conversation: %s", got)
	}
}

func subtypeName(number uint32) string { return vncreport.DescribeSubtype(number).Name }

func TestVNCClientsWithoutTLS(t *testing.T) {
	const hello = "RFB 003.008\n"
	for name, test := range map[string]struct{ sent, says string }{
		"nothing":               {"", "sent no VNC version"},
		"something else":        {"GET / HTTP/1.1", "not a VNC version"},
		"an old version":        {"RFB 003.003\n", "before security types could be chosen"},
		"leaves at VeNCrypt":    {hello, "does not know VNC's TLS"},
		"chooses another":       {hello + "\x02", "security type 2"},
		"no VeNCrypt version":   {hello + "\x13", "no VeNCrypt version"},
		"VeNCrypt 0.1":          {hello + "\x13\x00\x01", "does not speak VeNCrypt 0.2"},
		"leaves at the kinds":   {hello + "\x13\x00\x02", "accepts none of them"},
		"chooses another kind":  {hello + "\x13\x00\x02\x00\x00\x01\x00", "subtype 256"},
		"no ClientHello at all": {hello + "\x13\x00\x02\x00\x00\x01\x04", ""},
	} {
		report, _ := readFrom(test.sent)
		if test.says == "" {
			if report.TLS == nil || len(report.TLS.Problems) != 1 || len(report.Problems) != 0 {
				t.Errorf("%s: %+v", name, report.TLS)
			}
			continue
		}
		if report.TLS != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], test.says) || report.StartTLSTranscript == nil {
			t.Errorf("%s: %+v, %q", name, report.TLS, report.Problems)
		}
	}
}

// unwritable is a client that has gone.
type unwritable struct{ after int }

func (u *unwritable) Write(p []byte) (int, error) {
	if u.after--; u.after < 0 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestVNCClientGone(t *testing.T) {
	for after := range 5 {
		var report netreport.Client
		in := bufio.NewReader(strings.NewReader("RFB 003.008\n\x13\x00\x02\x00\x00\x01\x04"))
		Listening{}.ReadClient(&report, in, &unwritable{after})
		if report.TLS != nil || len(report.Problems) != 1 {
			t.Errorf("after %d answers: %+v, %v", after, report.TLS, report.Problems)
		}
	}
}
