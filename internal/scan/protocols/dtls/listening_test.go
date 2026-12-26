package dtls

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// First packets of real clients (2026-12-25): "openssl s_client -dtls" 3.5.10 and
// "gnutls-cli --udp" 3.8.10, both on AlmaLinux 10 in FIPS mode, and wolfSSL 5.9.6's example
// client with "-u -v 4 --pqc SecP256r1MLKEM768".
const (
	opensslHello = "16feff00000000000000000091010000850000000000000085fefda6eed8195b4fd4ca3eec2bbead699418d5ba3e7a5cfa9d1616c0e4ecb993bfa200000014c02cc030c0adc02bc02fc0ac009fc09f009ec09e01000047ff01000100000b000403000102000a00080006001700190018002300000016000000170000000d001e001c0403050306030809080a080b08040805080604010501060103030301"
	gnutlsHello  = "16fefd000000000000000000ac010000a000000000000000a0fefd56aec2197cbbff0f0ab189d2f1af5a1062cb642a30da5952752a2845f36edac500000014c030c02fc02cc0adc02bc0ac009fc09f009ec09e01000062000b0002010000170000ff0100010000230000001c00024000000a0018001611ec11eb11ed00170019001801000101010201030104000d0020001e0904090509060403050306030809080a080b080408050806040105010601000500050100000000"
	wolfsslHello = "16fefd000000000000000000aa0100009e000000000000009efefdf8b2581c1455747e47b882d860e4c17a903c8f915d6f8cd8964005e54a5ab14c00000036130213011303c02cc02bc030c02f009f009ecca9cca8ccaac027c023c028c024c00ac009c014c013006b006700390033cc14cc13cc150100003e002b000302fefc000d001c001a0603050304030806080b0805080a08040809060105010401030100160000000a0004000211eb003300020000ff01000100"
)

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// inPieces writes a ClientHello that is in one record as records of a few bytes each.
func inPieces(packet []byte, size int) (pieces [][]byte) {
	header, body := packet[dtlsRecordHeader:dtlsRecordHeader+dtlsHandshakeHeader], packet[dtlsRecordHeader+dtlsHandshakeHeader:]
	for at := 0; at < len(body); at += size {
		part := body[at:min(at+size, len(body))]
		piece := append(bytes.Clone(packet[:11]), 0, byte(dtlsHandshakeHeader+len(part)))
		piece = append(piece, header[:6]...)
		piece = append(piece, 0, 0, byte(at), 0, 0, byte(len(part)))
		pieces = append(pieces, append(piece, part...))
	}
	return pieces
}

// gathered is what packets amount to, given as one.
func gathered(data []byte) protocol.Gathered {
	_, state, _ := Listening{}.Gather([][]byte{data})
	return state
}

func TestListeningReadsRealClients(t *testing.T) {
	for name, test := range map[string]struct {
		hello    string
		versions string
		suites   int
		groups   string
	}{
		"OpenSSL": {opensslHello, "DTLS 1.2", 10, "secp256r1 (P-256) secp521r1 (P-521) secp384r1 (P-384)"},
		"GnuTLS":  {gnutlsHello, "DTLS 1.2", 10, "X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 secp256r1 (P-256) secp521r1 (P-521) secp384r1 (P-384) ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192"},
		"wolfSSL": {wolfsslHello, "DTLS 1.3", 27, "SecP256r1MLKEM768"},
	} {
		packet := unhex(t, test.hello)
		pieces := inPieces(packet, 50)
		slices.Reverse(pieces)
		for how, data := range map[string][]byte{"whole": packet, "in pieces, last first": slices.Concat(pieces...), "sent twice": slices.Concat(packet, packet)} {
			if got := gathered(data); got != protocol.GatheredWhole {
				t.Errorf("%s, %s: gathered %d", name, how, got)
			}
			var report netreport.Client
			reply := Listening{}.ReadDatagram(&report, data)
			if len(reply) != 15 || reply[0] != recordAlert || len(report.TLS.Problems) != 0 {
				t.Fatalf("%s, %s: reply % x, problems %v", name, how, reply, report.TLS.Problems)
			}
			versions, groups := []string{}, []string{}
			for _, v := range report.TLS.ProtocolVersions {
				versions = append(versions, v.Version)
			}
			for _, g := range report.TLS.Groups {
				groups = append(groups, g.Name)
			}
			if strings.Join(versions, " ") != test.versions || strings.Join(groups, " ") != test.groups || len(report.TLS.CipherSuites) != test.suites {
				t.Errorf("%s, %s: %v, %d suites, %v", name, how, versions, len(report.TLS.CipherSuites), groups)
			}
			if first := report.TLS.CipherSuites[0]; name == "wolfSSL" && (!first.IsTLS13() || first.KeyExchange != "see DTLS 1.3 groups") {
				t.Errorf("%s: %+v", name, first)
			}
			if got := (Listening{}).Conversation(data); got != (Listening{}).Conversation(packet) || len(got) != 32 {
				t.Errorf("%s, %s: conversation %x", name, how, got)
			}
		}
		if got := gathered(slices.Concat(pieces[1:]...)); got != protocol.GatheredPart {
			t.Errorf("%s with a piece missing: gathered %d", name, got)
		}
	}
}

func TestListeningRefusesOtherData(t *testing.T) {
	hello := unhex(t, opensslHello)
	changed := func(at int, value byte) []byte { b := bytes.Clone(hello); b[at] = value; return b }
	for name, test := range map[string]struct {
		data []byte
		want protocol.Gathered
		says string
	}{
		"an alert":              {refusal, protocol.GatheredNothing, "no ClientHello"},
		"an encrypted record":   {changed(4, 1), protocol.GatheredNothing, "no ClientHello"},
		"a ServerHello":         {changed(13, 2), protocol.GatheredNothing, "no ClientHello"},
		"text":                  {[]byte("hello there, listener"), protocol.GatheredWhole, "did not send DTLS"},
		"a few bytes":           {[]byte{22, 0xFE}, protocol.GatheredWhole, "did not send DTLS"},
		"a TLS record":          {changed(1, 3), protocol.GatheredWhole, "did not send DTLS"},
		"cut short":             {hello[:80], protocol.GatheredWhole, "cut short"},
		"an implausible length": {changed(14, 0x20), protocol.GatheredWhole, "implausibly long"},
		"a piece":               {inPieces(hello, 60)[0], protocol.GatheredPart, "did not arrive"},
		"a session id too long": {changed(25+34, 0xFF), protocol.GatheredWhole, "ClientHello"},
		"a cookie too long":     {changed(25+35, 0xFF), protocol.GatheredWhole, "ClientHello"},
		"suites too long":       {changed(25+36, 0xFF), protocol.GatheredWhole, "ClientHello"},
	} {
		if got := gathered(test.data); got != test.want {
			t.Errorf("%s: gathered %d, want %d", name, got, test.want)
		}
		var report netreport.Client
		reply := Listening{}.ReadDatagram(&report, test.data)
		if reply != nil || len(report.TLS.Problems) != 1 || !strings.Contains(report.TLS.Problems[0], test.says) {
			t.Errorf("%s: reply % x, problems %q", name, reply, report.TLS.Problems)
		}
	}
	if got := (Listening{}).Conversation([]byte("x")); got != "" {
		t.Errorf("conversation %q", got)
	}
}

func FuzzListening(f *testing.F) {
	for _, hello := range []string{opensslHello, gnutlsHello, wolfsslHello} {
		f.Add(unhex(f, hello))
		f.Add(slices.Concat(inPieces(unhex(f, hello), 40)...))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		gathered(data)
		Listening{}.Conversation(data)
		var report netreport.Client
		reply := Listening{}.ReadDatagram(&report, data)
		if report.TLS == nil || reply == nil && len(report.TLS.Problems) == 0 {
			t.Error("neither read nor a problem")
		}
	})
}
