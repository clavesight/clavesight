package tpm

// Fuzz tests: they feed the reading of the TPM's answers with random
// changes of real-shaped ones, to find input that makes it crash (a
// "panic"). A faulty or emulated TPM may answer anything.
//
// "go test" runs the fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run:
//
//	go test ./host/tpm -run '^$' -fuzz '^FuzzReply$' -fuzztime 5m

import (
	"encoding/binary"
	"testing"
)

// FuzzReply checks the reading of a TPM 2.0 and a TPM 1.2 answer to the
// question "who made you, and which firmware do you run?".
func FuzzReply(f *testing.F) {
	reply := []byte{0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 8}
	for i, value := range []string{"IFX\x00", "SLB9", "670\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x07\x00\x55", "\x00\x11\xcb\x00"} {
		reply = binary.BigEndian.AppendUint32(reply, uint32(0x105+i))
		reply = append(reply, value...)
	}
	f.Add(reply)
	f.Add([]byte{0, 0xc4, 0, 0, 0, 29, 0, 0, 0, 0, 0, 0, 0, 15, 0, 0x30, 1, 2, 18, 158, 0, 2, 3, 'I', 'B', 'M', 0, 0, 0})
	f.Fuzz(func(t *testing.T, reply []byte) {
		parse20(reply, &Info{Version: "2.0"})
		parse12(reply, &Info{Version: "1.2"})
	})
}
