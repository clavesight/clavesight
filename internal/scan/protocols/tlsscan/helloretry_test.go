package tlsscan

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// TestHelloRetryRequestRandom: RFC 8446 (section 4.1.3) defines the value as
// the SHA-256 of these words, so it can be checked and not only copied.
func TestHelloRetryRequestRandom(t *testing.T) {
	if want := sha256.Sum256([]byte("HelloRetryRequest")); !bytes.Equal(helloRetryRequestRandom, want[:]) {
		t.Errorf("% x", helloRetryRequestRandom)
	}
}
