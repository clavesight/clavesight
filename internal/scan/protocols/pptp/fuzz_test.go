package pptp

import "testing"

// FuzzStartReply reads a PPTP server's answer. It is always 156 bytes: the
// scan reads that many before parsing.
func FuzzStartReply(f *testing.F) {
	f.Add(make([]byte, messageLength))
	f.Add([]byte("\x00\x9c\x00\x01\x1a\x2b\x3c\x4d\x00\x02\x00\x00"))
	f.Fuzz(func(t *testing.T, reply []byte) {
		full := make([]byte, messageLength)
		copy(full, reply)
		if fields, err := parseStartReply(full); err == nil && fields == nil {
			t.Error("no fields and no error")
		}
	})
}
