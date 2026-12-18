package main

import (
	"strings"
	"testing"
)

// TestAfterListen checks the command suggested after listening: it must give
// what it says, so -target is named only where it can pick a client out.
func TestAfterListen(t *testing.T) {
	for _, test := range []struct {
		clients [][2]string // address and protocol
		want    string
	}{
		{[][2]string{{"192.0.2.10", "tls"}, {"192.0.2.10", "tls"}}, "one client's full report: clavesight -from r.jsonl -target 192.0.2.10 -report text"},
		{[][2]string{{"192.0.2.10", "tls"}, {"192.0.2.11", "tls"}}, "one client's full report: clavesight -from r.jsonl -target ADDRESS -report text"},
		{[][2]string{{"192.0.2.10", "tls"}, {"192.0.2.10", "ssh"}}, "the readiness of each client: clavesight -from r.jsonl -report text"},
	} {
		var seen clientsSeen
		for _, client := range test.clients {
			seen.add(client[0], client[1])
		}
		var got strings.Builder
		destination{path: "r.jsonl"}.afterListen(&got, len(test.clients), seen, "")
		if !strings.Contains(got.String(), test.want) {
			t.Errorf("clients %v: %q does not contain %q", test.clients, got.String(), test.want)
		}
	}
}
