package pptp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
)

// TestRepliesThatAreNotOurs: a message must be a whole Start-Control-
// Connection-Reply, whichever part of it is wrong.
func TestRepliesThatAreNotOurs(t *testing.T) {
	for name, change := range map[string]func([]byte){
		"cookie": func(m []byte) { m[4]++ }, "length": func(m []byte) { m[1]++ }, "kind": func(m []byte) { m[9] = startRequest },
	} {
		message := startReplyMessage(1, "vpn", "maker")
		change(message)
		address, _ := startServer(t, message)
		report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
		if report.ServerDetected || len(report.Primitives) != 0 || !slices.Equal(report.Incomplete, []string{coverage.NoAnswer}) {
			t.Errorf("wrong %s: %+v", name, report)
		}
	}
}

// TestReplyInWords: names are cleaned, a firmware revision of 0 means none,
// and a refusal still shows a PPTP server.
func TestReplyInWords(t *testing.T) {
	message := startReplyMessage(9, " a\x01b\x7f~\x00hidden", "")
	message[27] = 0
	address, received := startServer(t, message)
	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	if report.HostName != "ab~" || report.FirmwareRevision != "" || report.ServerReply != "answered with result code 9" || !report.ServerDetected {
		t.Errorf("report %+v", report)
	}
	if len(report.Notes) != 3 {
		t.Errorf("notes %q", report.Notes)
	}
	request := string(<-received)
	if strings.TrimRight(request[28:92], "\x00") != "clavesight" || strings.TrimRight(request[92:156], "\x00") != "clavesight" {
		t.Errorf("we call ourselves %q", request[28:156])
	}
	for code, want := range resultCodes {
		if got := describeResult(code); got != want {
			t.Errorf("code %d: %q", code, got)
		}
	}
}
