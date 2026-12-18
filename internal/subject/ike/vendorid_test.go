package ike

import (
	"encoding/hex"
	"strings"
	"testing"
)

// A vendor ID is bytes a client chooses: a known one is named, printable
// text is quoted, and anything else is shown in hex only.
func TestDescribeVendorID(t *testing.T) {
	for prefix, name := range vendorIDNames {
		body, err := hex.DecodeString(prefix)
		if err != nil {
			t.Fatalf("%q is not whole bytes: %v", prefix, err)
		}
		if got := describeVendorID(body); !strings.HasPrefix(got, name+" (") {
			t.Errorf("%s: %q", name, got)
		}
		break // one known value is enough
	}
	for _, c := range []struct {
		body []byte
		want string
	}{
		{[]byte("Acme VPN"), `"Acme VPN" (41636d652056504e)`},
		{[]byte("bad\x1b[2J"), "6261641b5b324a"},
		{[]byte{0, 1, 0xff}, "0001ff"},
		{nil, ""},
	} {
		if got := describeVendorID(c.body); got != c.want {
			t.Errorf("%q: got %q, want %q", c.body, got, c.want)
		}
	}
}
