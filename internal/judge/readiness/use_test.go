package readiness

import "testing"

// A program that listens on the same port number over TCP and UDP is described
// with both, so that the reader can tell them apart.
func TestUsageDescribesTCPAndUDP(t *testing.T) {
	u := NewUsage()
	u.Add("dtls-server", []int{443}, []int{443})
	if got := u.describe(); got != "dtls-server; listening on 443 and on UDP 443" {
		t.Errorf("both: %q", got)
	}
}
