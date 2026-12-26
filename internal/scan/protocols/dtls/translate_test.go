package dtls

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// helloBody is a TLS ClientHello body with the version and version list given
// (nil for no list).
func helloBody(version uint16, versions ...uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 2, 0xAA, 0xBB)          // session id
	body = append(body, 0, 2, 0x13, 0x01, 1, 0) // a suite, no compression
	extensions := []byte{0, 23, 0, 0}
	if versions != nil {
		list := []byte{}
		for _, v := range versions {
			list = binary.BigEndian.AppendUint16(list, v)
		}
		extensions = append(extensions, 0, extensionSupportedVersions, 0, byte(len(list)+1), byte(len(list)))
		extensions = append(extensions, list...)
	}
	return append(binary.BigEndian.AppendUint16(body, uint16(len(extensions))), extensions...)
}

// TestVersionsTranslated: each TLS version becomes its DTLS one, and those
// with none are refused.
func TestVersionsTranslated(t *testing.T) {
	for name, test := range map[string]struct {
		body []byte
		want uint16 // 0: refused
	}{
		"TLS 1.0": {helloBody(0x0301), 0},
		"TLS 1.1": {helloBody(tlsVersion11), dtlsVersion10},
		"TLS 1.2": {helloBody(tlsVersion12), dtlsVersion12},
		"TLS 1.3": {helloBody(tlsVersion12, tlsVersion12, tlsVersion13), dtlsVersion12},
	} {
		before, after, err := splitClientHello(test.body)
		if test.want == 0 {
			if err != errVersionNotDTLS {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		session := []byte{2, 0xAA, 0xBB}
		if name == "TLS 1.3" {
			session = []byte{0} // DTLS 1.3 sends none
		}
		if err != nil || binary.BigEndian.Uint16(before) != test.want || !bytes.Equal(before[34:], session) {
			t.Errorf("%s: %x, %v", name, before, err)
		}
		if has := bytes.Contains(after, []byte{0xFE, 0xFC}); has != (name == "TLS 1.3") {
			t.Errorf("%s: DTLS 1.3 in the list: %v", name, has)
		}
	}
	// Wherever the hello ends early, it is refused, except where one with no
	// extensions would end.
	whole := helloBody(tlsVersion12, tlsVersion13)
	noExtensions := 2 + 32 + 3 + 6
	for length := range whole {
		_, _, err := splitClientHello(whole[:length])
		if refused := err != nil; refused != (length < noExtensions-1 || length > noExtensions+1) {
			t.Errorf("%d of %d bytes: %v", length, len(whole), err)
		}
	}
}

// TestServerHelloTranslated: the version goes back to TLS, and one cut short
// is passed on as it is.
func TestServerHelloTranslated(t *testing.T) {
	hello := func(version uint16, extensions ...byte) []byte {
		body := binary.BigEndian.AppendUint16(nil, version)
		body = append(body, make([]byte, 32)...)
		body = append(body, 1, 0xCC, 0x13, 0x01, 0)
		return append(binary.BigEndian.AppendUint16(body, uint16(len(extensions))), extensions...)
	}
	for name, test := range map[string]struct{ from, want []byte }{
		"DTLS 1.0":        {hello(dtlsVersion10), hello(tlsVersion11)},
		"DTLS 1.2":        {hello(dtlsVersion12), hello(tlsVersion12)},
		"DTLS 1.3":        {hello(dtlsVersion12, 0, 23, 0, 0, 0, 43, 0, 2, 0xFE, 0xFC), hello(tlsVersion12, 0, 23, 0, 0, 0, 43, 0, 2, 3, 4)},
		"another version": {hello(dtlsVersion12, 0, 43, 0, 2, 0xFE, 0xFD), hello(tlsVersion12, 0, 43, 0, 2, 0xFE, 0xFD)},
		"another kind":    {hello(dtlsVersion12, 0, 51, 0, 2, 0xFE, 0xFC), hello(tlsVersion12, 0, 51, 0, 2, 0xFE, 0xFC)},
	} {
		if got := serverHelloToTLS(test.from); !bytes.Equal(got, test.want) {
			t.Errorf("%s: got %x\nwant %x", name, got, test.want)
		}
	}
	whole := hello(dtlsVersion12, 0, 43, 0, 2, 0xFE, 0xFC)
	for length := range whole {
		if got := serverHelloToTLS(whole[:length]); len(got) != length || bytes.HasSuffix(got, []byte{3, 4}) {
			t.Errorf("%d of %d bytes: %x", length, len(whole), got)
		}
	}
}

// TestPiecesOutOfOrder: a message in pieces is put together whatever order
// they come in; repeats, damage and contradictions do no harm.
func TestPiecesOutOfOrder(t *testing.T) {
	c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
	hello := slices.Concat([]byte{0xFE, 0xFD}, make([]byte, 32), []byte{0, 0xC0, 0x2F, 0, 0, 0})
	total := len(hello)
	piece := func(from, to int) []byte { return handshakeRecord(2, 4, hello[from:to], from, total) }
	wrongLength := handshakeRecord(2, 4, hello[:5], 0, total+1)
	wrongKind := handshakeRecord(11, 4, hello[:5], 0, total)
	past := handshakeRecord(2, 4, hello[:5], total-2, total)
	notOurs := piece(0, 5)
	notOurs[0] = 24
	encrypted := piece(0, 5)
	encrypted[4] = 1 // the epoch
	for _, packet := range [][]byte{
		piece(20, total), wrongLength, wrongKind, past, notOurs, encrypted, []byte("rubbish"), piece(10, 25)[:20], piece(20, total), piece(10, 25),
	} {
		if err := c.handlePacket(packet); err != nil || len(c.ready) != 0 {
			t.Fatalf("after %x: ready %x, %v", packet, c.ready, err)
		}
	}
	if err := c.handlePacket(piece(0, 10)); err != nil {
		t.Fatal(err)
	}
	want := slices.Concat([]byte{recordHandshake, 3, 3, 0, byte(total + 4), 2, 0, 0, byte(total), 3, 3}, hello[2:])
	if !bytes.Equal(c.ready, want) {
		t.Errorf("got  %x\nwant %x", c.ready, want)
	}
}

// TestNotAHello: only a ClientHello can be sent.
func TestNotAHello(t *testing.T) {
	good := tlsClientHello()
	for name, record := range map[string][]byte{
		"empty": {}, "short": good[:8], "an alert": append([]byte{recordAlert}, good[1:]...),
		"another message": append(append(slices.Clone(good[:5]), 11), good[6:]...),
	} {
		c := newConn(discardConn{}, &atomic.Bool{}, &atomic.Int64{})
		if _, err := c.Write(record); err != errBadHello {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestShortestRoundTripKept: only a quicker answer changes it, and one to a
// repeated question tells nothing.
func TestShortestRoundTripKept(t *testing.T) {
	var known atomic.Int64
	measure := func(taken time.Duration, resends int) time.Duration {
		c := newConn(discardConn{}, &atomic.Bool{}, &known)
		c.sentFresh, c.resends = time.Now().Add(-taken), resends
		c.measureRoundTrip()
		c.sentFresh = time.Now()
		c.measureRoundTrip() // the first packet only
		return time.Duration(known.Load())
	}
	if got := measure(80*time.Millisecond, 1); got != 0 {
		t.Errorf("after a repeat: %v", got)
	}
	if got := measure(80*time.Millisecond, 0); got < 80*time.Millisecond || got > time.Second {
		t.Errorf("first: %v", got)
	}
	if got := measure(2*time.Second, 0); got > time.Second {
		t.Errorf("a slower one was kept: %v", got)
	}
	if got := measure(20*time.Millisecond, 0); got > 75*time.Millisecond {
		t.Errorf("a quicker one was not kept: %v", got)
	}
}
