package ssh

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// kexInitWith makes a KEXINIT payload holding these lists.
func kexInitWith(lists ...string) []byte {
	payload := append([]byte{messageKexInit}, make([]byte, 16)...)
	for _, list := range lists {
		payload = append(payload, byte(len(list)>>24), byte(len(list)>>16), byte(len(list)>>8), byte(len(list)))
		payload = append(payload, list...)
	}
	return payload
}

// packet wraps a payload as SSH sends it, with 4 bytes of padding.
func packet(payload []byte) []byte {
	length := len(payload) + 1 + 4
	out := append([]byte{byte(length >> 24), byte(length >> 16), byte(length >> 8), byte(length), 4}, payload...)
	return append(out, 0, 0, 0, 0)
}

// TestHugeListLength: a list claiming nearly 4 GB is refused. As a signed
// 32-bit number that length is negative, which must not get past the check
// on a 32-bit computer (run this with GOARCH=386 to see).
func TestHugeListLength(t *testing.T) {
	for _, first := range []byte{0x7F, 0x80, 0xFF} {
		payload := append(kexInitWith(), first, 0xFF, 0xFF, 0xF0)
		if _, err := parseKexInit(append(payload, "curve25519-sha256"...)); err == nil {
			t.Errorf("length starting %#x accepted", first)
		}
	}
}

// TestKexInitCutShort: wherever the message ends early, that is an error.
func TestKexInitCutShort(t *testing.T) {
	whole := kexInitWith("a,b", "c", "d", "e", "f", "g", "", "none")
	kex, err := parseKexInit(whole)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(kex.KeyExchangeAlgorithms, "+") != "a+b" || len(kex.CompressionClientToServer) != 0 || len(kex.CompressionServerToClient) != 1 {
		t.Errorf("lists: %+v", kex)
	}
	for length := range whole {
		if _, err := parseKexInit(whole[:length]); err == nil {
			t.Errorf("%d of %d bytes: no error", length, len(whole))
		}
	}
	other := bytes.Clone(whole)
	other[0] = 21
	if _, err := parseKexInit(other); err == nil {
		t.Error("another message was read as a KEXINIT")
	}
}

// TestPacketLengths: a packet too big, or too small for its own padding, is
// not read.
func TestPacketLengths(t *testing.T) {
	for name, header := range map[string][]byte{
		"35001 bytes":           {0, 0, 0x88, 0xB9, 4},
		"smaller than padding":  {0, 0, 0, 5, 5},
		"negative as a 32-bit":  {0xFF, 0xFF, 0xFF, 0xFF, 0},
		"no room for even that": {0, 0, 0, 0, 0},
	} {
		body := append(bytes.Clone(header), make([]byte, 40000)...)
		if _, err := readPacket(bufio.NewReader(bytes.NewReader(body))); err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Errorf("%s: %v", name, err)
		}
	}
	largest := append([]byte{0, 0, 0x88, 0xB8, 4}, make([]byte, 34999)...)
	if payload, err := readPacket(bufio.NewReader(bytes.NewReader(largest))); err != nil || len(payload) != 34995 {
		t.Errorf("35000 bytes: %d, %v", len(payload), err)
	}
}

// TestClientsThatGoWrong: each way a client's opening can fail is reported,
// with what was read before it.
func TestClientsThatGoWrong(t *testing.T) {
	good := string(packet(kexInitWith("curve25519-sha256,ext-info-c", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none")))
	for _, test := range []struct{ name, sent, banner, problem string }{
		{"version 1", "SSH-1.5-old\r\n", "SSH-1.5-old", "only speaks SSH version 1"},
		{"no packet", "SSH-2.0-x\r\n", "SSH-2.0-x", "could not read the KEXINIT message"},
		{"not a KEXINIT", "SSH-2.0-x\r\n" + string(packet([]byte{21})), "SSH-2.0-x", "did not send a KEXINIT"},
		{"nothing", "", "", "did not receive an SSH banner"},
		{"a line far too long", strings.Repeat("x", 5000) + "\n", "", "a line was far too long"},
		{"versions 1 and 2", "SSH-1.99-both\r\n" + good, "SSH-1.99-both", ""},
		{"version 2", "SSH-2.0-new\r\n" + good, "SSH-2.0-new", ""},
	} {
		var sent bytes.Buffer
		report := ScanClient(bufio.NewReader(strings.NewReader(test.sent)), &sent)
		if report.ClientBanner != test.banner || sent.String() != serverBanner {
			t.Errorf("%s: banner %q, sent %q", test.name, report.ClientBanner, sent.String())
		}
		problems := strings.Join(report.Problems, "\n")
		if (test.problem == "") != (problems == "") || !strings.Contains(problems, test.problem) {
			t.Errorf("%s: problems %q, want %q", test.name, problems, test.problem)
		}
		if (len(report.KeyExchange) == 1) != (test.problem == "") || (len(report.ExtensionMarkers) == 1) != (test.problem == "") {
			t.Errorf("%s: %+v", test.name, report)
		}
		if report.KeyExchange == nil || report.Encryption == nil || report.MAC == nil || report.Compression == nil {
			t.Errorf("%s: a list is null, not empty", test.name)
		}
	}
}
