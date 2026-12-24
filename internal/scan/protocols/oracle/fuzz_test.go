package oracle

// Fuzz tests: they feed the reading of an Oracle listener's answer with
// random changes of real ones, to find input that makes the code crash
// (a "panic"), hang or use too much memory. A server can send anything at
// all.
//
// "go test" runs the fuzz test only on its starting answers (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run:
//
//	go test ./internal/scan/protocols/oracle -run '^$' -fuzz '^FuzzListenerReply$' -fuzztime 5m

import (
	"bytes"
	"net"
	"testing"
)

// FuzzListenerReply checks the reading of one TNS packet and its
// description in the report.
func FuzzListenerReply(f *testing.F) {
	f.Add([]byte(refusePacket("(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))")))
	f.Add([]byte(resendPacket))
	f.Fuzz(func(t *testing.T, answer []byte) {
		reply, err := readReply(&replayConn{reply: bytes.NewReader(answer)})
		if err == nil {
			describeReply(reply)
		}
	})
}

// replayConn is a connection whose other end sends the given bytes and then
// hangs up.
type replayConn struct {
	net.Conn // left empty: only Read is used
	reply    *bytes.Reader
}

func (c *replayConn) Read(into []byte) (int, error) { return c.reply.Read(into) }
