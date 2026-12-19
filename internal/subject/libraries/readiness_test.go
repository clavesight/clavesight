package libraries

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
)

// The reason a built-in TLS library has no ML-KEM: for rustls it names what
// the program's cryptography library means, and otherwise says no more.
func TestNoMLKEM(t *testing.T) {
	for description, want := range map[string]string{
		libfiles.InsideRust + ", with ring 0.17.14":    "no ML-KEM: built with the ring cryptography library (0.17.14), which has none",
		libfiles.InsideRust + ", with aws-lc-rs 1.0.0": "no ML-KEM: this version of rustls is too old to offer it",
		libfiles.InsideChromium:                        "no ML-KEM",
	} {
		if got := noMLKEM(hostreport.Library{Description: description}); got != want {
			t.Errorf("noMLKEM(%q) = %q, want %q", description, got, want)
		}
	}
}
