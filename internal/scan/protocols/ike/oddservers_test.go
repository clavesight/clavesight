package ike

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	ikesubject "github.com/clavesight/clavesight/internal/subject/ike"
)

// plainPolicy is a server with one of everything and no ML-KEM.
func plainPolicy() serverPolicy {
	return serverPolicy{encryption: []transform{{transformEncryption, 20, 256}}, prf: []uint16{5}, groups: []uint16{19}}
}

// scanPolicy scans a stand-in with this policy.
func scanPolicy(t *testing.T, policy serverPolicy) *ikereport.Report {
	t.Helper()
	return (&Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond}).Scan()
}

// wantProblem checks that one of the report's problems contains text.
func wantProblem(t *testing.T, report *ikereport.Report, text string) {
	t.Helper()
	if !strings.Contains(strings.Join(report.Problems, "\n"), text) {
		t.Errorf("problems %q\nwant %q", report.Problems, text)
	}
}

// payloadsOf reads a message's payloads: type and body.
func payloadsOf(message []byte) []payload {
	result := []payload{}
	next, rest := message[16], message[28:]
	for next != payloadNone && len(rest) >= 4 {
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		result = append(result, payload{next, rest[4:length]})
		next, rest = rest[0], rest[length:]
	}
	return result
}

// refusal is a reply holding only a notify of this type.
func refusal(request []byte, notifyType uint16) []byte {
	return reply(request[:8], payload{payloadNotify, notifyBody(notifyType, nil)})
}

// isRefusal says whether a reply is NO_PROPOSAL_CHOSEN.
func isRefusal(message []byte) bool {
	response, err := parseIKEv2Message(message)
	if err != nil {
		return false
	}
	_, found := response.findNotify(notifyNoProposalChosen)
	return found
}

// cookieFrom makes a cookie as Libreswan does, from the client's nonce and SPI
// as well as a secret: any change to the request spoils it.
func cookieFrom(request []byte, secret string) []byte {
	cookie := append([]byte(secret), request[:8]...)
	for _, p := range payloadsOf(request) {
		if p.Type == payloadNonce {
			cookie = append(cookie, p.Body...)
		}
	}
	return cookie
}

// cookieGiven is the cookie in a request, which must come first.
func cookieGiven(request []byte) []byte {
	first := payloadsOf(request)[0]
	if first.Type != payloadNotify || binary.BigEndian.Uint16(first.Body[2:4]) != notifyCookie {
		return nil
	}
	return first.Body[4:]
}

// TestCookieMadeFromTheNonce: the request that returns a cookie is otherwise
// the same as the first, or a server such as Libreswan asks again.
func TestCookieMadeFromTheNonce(t *testing.T) {
	t.Parallel()
	policy := plainPolicy()
	policy.alter = func(request, answer []byte) []byte {
		if request[17]>>4 == 2 && !bytes.Equal(cookieGiven(request), cookieFrom(request, "secret")) {
			return reply(request[:8], payload{payloadNotify, notifyBody(notifyCookie, cookieFrom(request, "secret"))})
		}
		return answer
	}
	report := scanPolicy(t, policy)
	checkNames(t, "key exchange", report.KeyExchange, []string{"ECP-256 (NIST P-256)"})
	if len(report.Problems) != 0 || report.ServerChoice == nil {
		t.Errorf("problems %q, choice %+v", report.Problems, report.ServerChoice)
	}
}

// TestCookieSecretChanged: a server whose secret changes between the two
// requests asks a second time, which is not a refusal.
func TestCookieSecretChanged(t *testing.T) {
	t.Parallel()
	policy := plainPolicy()
	policy.alter = func(request, answer []byte) []byte {
		if request[17]>>4 != 2 || string(cookieGiven(request)) == "new" {
			return answer
		}
		cookie := "old"
		if string(cookieGiven(request)) == "old" {
			cookie = "new"
		}
		return reply(request[:8], payload{payloadNotify, notifyBody(notifyCookie, []byte(cookie))})
	}
	report := scanPolicy(t, policy)
	checkNames(t, "key exchange", report.KeyExchange, []string{"ECP-256 (NIST P-256)"})
	if len(report.Problems) != 0 {
		t.Errorf("problems %q", report.Problems)
	}
}

// TestCookieAskedForEver: a server that never accepts a cookie has said nothing
// of its algorithms, so the answer is "unknown", not "no".
func TestCookieAskedForEver(t *testing.T) {
	t.Parallel()
	var asked atomic.Int64
	policy := plainPolicy()
	policy.alter = func(request, answer []byte) []byte {
		if request[17]>>4 != 2 {
			return nil
		}
		asked.Add(1)
		return reply(request[:8], payload{payloadNotify, notifyBody(notifyCookie, []byte("another"))})
	}
	report := scanPolicy(t, policy)
	if asked.Load() != cookieTries {
		t.Errorf("%d requests, want %d", asked.Load(), cookieTries)
	}
	wantProblem(t, report, "to ask for a cookie again and again")
	if report.IKEv2Supported || !slices.Contains(report.Incomplete, coverage.NoAnswer) {
		t.Errorf("supported %v, incomplete %v", report.IKEv2Supported, report.Incomplete)
	}
	if got := (ikesubject.Subject{}).Readiness(&netreport.Server{IKE: report}); got.Answer != hostreport.ReadyUnknown {
		t.Errorf("readiness %+v", got)
	}
}

// TestEchoIsNoServer: something that sends back whatever it is sent (UDP port
// 7, or a test tool) is not a server that accepts every algorithm there is.
func TestEchoIsNoServer(t *testing.T) {
	t.Parallel()
	for _, marker := range []bool{false, true} {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go func() {
			buffer := make([]byte, 65536)
			for {
				n, from, err := conn.ReadFrom(buffer)
				if err != nil {
					return
				}
				conn.WriteTo(buffer[:n], from)
			}
		}()
		report := (&Scanner{Address: conn.LocalAddr().String(), Timeout: 150 * time.Millisecond, NATTraversal: marker}).Scan()
		wantProblem(t, report, "no IKEv2 answer")
		if report.IKEv2Supported || report.IKEv1Detected || report.IKEv1 != "not detected" {
			t.Errorf("marker %v: IKEv2 %v, IKEv1 %v (%s)", marker, report.IKEv2Supported, report.IKEv1Detected, report.IKEv1)
		}
	}
}

// TestIsRequest: only messages that cannot be replies.
func TestIsRequest(t *testing.T) {
	t.Parallel()
	sent := buildIKEv1Probe(newSPI(), ikev1Offers[0])
	other := append(slices.Clone(sent), 0)
	v2 := reply(newSPI(), payload{payloadNonce, nil})
	noFlag := slices.Clone(v2)
	noFlag[19] = 0
	for name, c := range map[string]struct {
		message []byte
		want    bool
	}{
		"our own": {sent, true}, "another in version 1": {other, false}, "version 2 reply": {v2, false},
		"version 2 request": {noFlag, true}, "cut short": {noFlag[:27], false},
	} {
		if got := isRequest(c.message, sent); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestMadeUpExchangeUnanswered: when the check for a server that ignores the
// post-quantum part is lost, its ML-KEM is not known, rather than supported.
func TestMadeUpExchangeUnanswered(t *testing.T) {
	t.Parallel()
	policy := plainPolicy()
	policy.ignoreAdditional = true
	policy.alter = func(request, answer []byte) []byte {
		if request[17]>>4 == 2 && bytes.Contains(request, binary.BigEndian.AppendUint16([]byte{transformAdditional1, 0}, madeUpExchange)) {
			return nil
		}
		return answer
	}
	report := scanPolicy(t, policy)
	checkNames(t, "post-quantum", report.PostQuantumKeyExchange, nil)
	wantProblem(t, report, ikereport.UnansweredPostQuantum+" (ML-KEM-")
	if notes := strings.Join(report.Notes, "\n"); !strings.Contains(notes, "did not answer the check") || strings.Contains(notes, "No post-quantum") {
		t.Errorf("notes %q", report.Notes)
	}
	if got := (ikesubject.Subject{}).Readiness(&netreport.Server{IKE: report}); got.Answer != hostreport.ReadyUnknown {
		t.Errorf("readiness %+v", got)
	}
}

// TestRefusedGroupWhenMLKEMIsDropped: a server that drops offers with ML-KEM
// and cannot use its first group still tells its choice with the next.
func TestRefusedGroupWhenMLKEMIsDropped(t *testing.T) {
	t.Parallel()
	policy := plainPolicy()
	policy.groups, policy.unusableGroups, policy.loseAdditional = []uint16{31, 19}, []uint16{31}, true
	report := scanPolicy(t, policy)
	if report.ServerChoice == nil || report.ServerChoice.KeyExchange != "ECP-256 (NIST P-256)" {
		t.Errorf("choice %+v, problems %q", report.ServerChoice, report.Problems)
	}
}

// TestServersThatAnswerOddly: what the scan makes of answers outside the
// usual ones.
func TestServersThatAnswerOddly(t *testing.T) {
	t.Parallel()
	first := func(then func(request, answer []byte) []byte) func(request, answer []byte) []byte {
		var count atomic.Int64
		return func(request, answer []byte) []byte {
			if request[17]>>4 == 2 && count.Add(1) > 1 {
				return then(request, answer)
			}
			return answer
		}
	}
	for _, c := range []struct {
		name       string
		alter      func(request, answer []byte) []byte
		problem    string
		incomplete string
		supported  bool
	}{
		{"answers in version 1", func(request, _ []byte) []byte {
			message := refusal(request, 14)
			message[17] = 0x10
			return message
		}, "answered the IKEv2 request in IKE version 1", "", false},
		{"answers with damage", func(request, _ []byte) []byte {
			message := refusal(request, 14)
			return message[:len(message)-1]
		}, "no IKEv2 answer: the port may be closed or filtered, or the server may ignore unknown peers (IKE reply has a bad", coverage.NoAnswer, false},
		{"refuses each group alone", first(func(request, _ []byte) []byte { return refusal(request, notifyNoProposalChosen) }),
			"accepted none of the key exchange groups tested", coverage.NotTested, true},
		{"answers with another error", func(request, answer []byte) []byte {
			if answer != nil && isRefusal(answer) {
				return refusal(request, 7)
			}
			return answer
		}, "the server answered some offers with IKEv2 error 7", "", true},
		{"refuses every real key", func(request, answer []byte) []byte {
			if response, err := parseIKEv2Message(answer); err == nil && response.Chosen != nil {
				return refusal(request, notifyNoProposalChosen)
			}
			return answer
		}, "did not accept the full offer", coverage.NotTested, true},
		{"loses every real key", func(request, answer []byte) []byte {
			if response, err := parseIKEv2Message(answer); err == nil && response.Chosen != nil {
				return nil
			}
			return answer
		}, "the full offer got no answer: no answer", coverage.NoAnswer, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			policy := plainPolicy()
			policy.alter = func(request, answer []byte) []byte {
				if request[17]>>4 == 1 {
					return nil
				}
				return c.alter(request, answer)
			}
			report := scanPolicy(t, policy)
			wantProblem(t, report, c.problem)
			if report.Silent { // even a damaged answer is one
				t.Error("said to be silent")
			}
			if len(report.Problems) != 1 || report.IKEv2Supported != c.supported {
				t.Errorf("problems %q, IKEv2 %v", report.Problems, report.IKEv2Supported)
			}
			if c.incomplete == "" && len(report.Incomplete) != 0 || c.incomplete != "" && !slices.Equal(report.Incomplete, []string{c.incomplete}) {
				t.Errorf("incomplete %v, want %q", report.Incomplete, c.incomplete)
			}
		})
	}
}

// TestStatusIsNoError: an answer with only an announcement is no acceptance,
// and not reported as an error either.
func TestStatusIsNoError(t *testing.T) {
	t.Parallel()
	for number, problems := range map[uint16]int{16383: 1, 16384: 0} {
		policy := plainPolicy()
		policy.alter = func(request, _ []byte) []byte { return refusal(request, number) }
		s := &Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond}
		if s.acceptsAsGiven(allProposals([]uint16{19}, nil), []uint16{19}) || len(s.problems) != problems {
			t.Errorf("%d: problems %q", number, s.problems)
		}
	}
}

// TestNoUsableKey: groups we can make no key for (Curve448 and Brainpool) are
// still found, and the report says what could not be checked.
func TestNoUsableKey(t *testing.T) {
	t.Parallel()
	policy := plainPolicy()
	policy.groups = []uint16{32}
	report := scanPolicy(t, policy)
	checkNames(t, "key exchange", report.KeyExchange, []string{"Curve448"})
	wantProblem(t, report, "could not make a key for any accepted group")
	if report.ServerChoice != nil || !slices.Equal(report.Incomplete, []string{coverage.NotTested}) {
		t.Errorf("choice %+v, incomplete %v", report.ServerChoice, report.Incomplete)
	}

	// Four groups refused: the fourth is not tried.
	policy.groups, policy.unusableGroups = []uint16{31, 19, 20, 21}, []uint16{31, 19, 20}
	report = scanPolicy(t, policy)
	wantProblem(t, report, "did not accept the full offer")
	policy.unusableGroups = []uint16{31, 19}
	report = scanPolicy(t, policy)
	if report.ServerChoice == nil {
		t.Fatalf("problems %q", report.Problems)
	}
	if !strings.Contains(strings.Join(report.Notes, "\n"), "Curve25519, ") {
		t.Errorf("notes %q", report.Notes)
	}
}

// TestAnnouncements: each feature is reported when announced and not when
// not, and the choice is named in full.
func TestAnnouncements(t *testing.T) {
	t.Parallel()
	const asksForCertificates = "asks for certificates but did not list"
	request := payload{payloadCertificateRequest, append([]byte{certificateEncodingX509Sign}, make([]byte, 40)...)}
	for _, c := range []struct {
		name     string
		payloads []payload
		feature  string
		noted    bool
	}{
		{"nothing", nil, "", false},
		{"certificates", []payload{request}, "", true},
		{"certificates and hashes", []payload{request, {payloadNotify, notifyBody(notifySignatureHashAlgorithms, []byte{0, 2, 0, 99, 7})}},
			"signature authentication with negotiated hash algorithms (RFC 7427)", false},
		{"fragments", []payload{{payloadNotify, notifyBody(notifyFragmentationSupported, nil)}}, "IKE fragmentation (RFC 7383)", false},
		{"intermediate", []payload{{payloadNotify, notifyBody(notifyIntermediateExchangeAllow, nil)}},
			"intermediate exchange (RFC 9242, needed for post-quantum key exchange)", false},
		{"preshared", []payload{{payloadNotify, notifyBody(notifyUsePPK, nil)}}, "post-quantum preshared keys (RFC 8784)", false},
		{"another certificate type", []payload{{payloadCertificateRequest, []byte{1, 2, 3}}, {payloadCertificateRequest, nil}}, "", false},
	} {
		policy := plainPolicy()
		policy.encryption, policy.integrity = []transform{{transformEncryption, 12, 256}}, []uint16{12}
		policy.alter = func(request, answer []byte) []byte {
			response, err := parseIKEv2Message(answer)
			if err != nil || response.Chosen == nil {
				return answer
			}
			return reply(request[:8], append([]payload{{payloadSA, buildSA([]proposal{*response.Chosen})}}, c.payloads...)...)
		}
		s := &Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond}
		report := &ikereport.Report{}
		s.realOffer(report, []uint16{19})

		want := ikereport.ServerChoiceReport{Encryption: "AES-CBC (256-bit key)", PRF: "HMAC-SHA2-256", Integrity: "HMAC-SHA2-256-128", KeyExchange: "ECP-256 (NIST P-256)"}
		if report.ServerChoice == nil || *report.ServerChoice != want {
			t.Errorf("%s: choice %+v, problems %q", c.name, report.ServerChoice, s.problems)
		}
		if got := strings.Join(report.Features, " | "); got != c.feature {
			t.Errorf("%s: features %q, want %q", c.name, got, c.feature)
		}
		if noted := strings.Contains(strings.Join(report.Notes, "\n"), asksForCertificates); noted != c.noted {
			t.Errorf("%s: notes %q", c.name, report.Notes)
		}
		if c.name == "certificates and hashes" {
			checkNames(t, c.name, report.SignatureHashes, []string{"SHA2-256", "unknown hash 99"})
		}
		if strings.HasPrefix(c.name, "certificates") != report.CertificateRequested || report.CertificateRequested && report.CertificateAuthoritiesRequested != 2 {
			t.Errorf("%s: certificates asked for %v, authorities %d", c.name, report.CertificateRequested, report.CertificateAuthoritiesRequested)
		}
	}
}

// TestGroupForKey: the key sent is never for a group on offer, and of the
// size its group needs.
func TestGroupForKey(t *testing.T) {
	t.Parallel()
	everyGroup := []uint16{}
	for _, group := range ikereport.KeyExchangeGroups {
		everyGroup = append(everyGroup, group.ID)
	}
	for _, c := range []struct {
		offered []uint16
		want    uint16 // 0: any that is not offered
	}{{nil, 14}, {[]uint16{31}, 14}, {[]uint16{14}, 19}, {[]uint16{19, 14}, 0}, {everyGroup, privateUseGroup}} {
		got := groupForKey(c.offered)
		if c.want != 0 && got.Group != c.want || containsID(c.offered, got.Group) || got.Group != privateUseGroup && len(got.Data) != keyExchangeSize(got.Group) || len(got.Data) == 0 {
			t.Errorf("offered %v: group %d with %d bytes, want %d", c.offered, got.Group, len(got.Data), c.want)
		}
		if got.Data[0]&0x80 != 0 {
			t.Errorf("group %d: the top bit is set", got.Group)
		}
	}
	// Random, or every scan could be told by its key.
	if a, b := groupForKey(nil), groupForKey(nil); bytes.Equal(a.Data, b.Data) {
		t.Error("the same key twice")
	}
	if a, b := realKey(14), realKey(14); bytes.Equal(a, b) || a[0]&0x80 != 0 {
		t.Error("the same MODP key twice, or one above the prime")
	}
}

// TestOtherPeoplesReplies: a packet that does not answer this request is
// passed over, and the reply after it is read.
func TestOtherPeoplesReplies(t *testing.T) {
	t.Parallel()
	for _, marker := range []bool{false, true} {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go func() {
			buffer := make([]byte, 65536)
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			message := buffer[:n]
			start := []byte{}
			if marker {
				start, message = []byte{0, 0, 0, 0}, message[4:]
				// A packet without the marker, and a NAT keepalive.
				conn.WriteTo(refusal(message, notifyNoProposalChosen), from)
				conn.WriteTo([]byte{0xFF}, from)
			}
			conn.WriteTo(append(slices.Clone(start), message[:7]...), from)
			conn.WriteTo(append(slices.Clone(start), refusal(newSPI(), notifyNoProposalChosen)...), from)
			conn.WriteTo(append(slices.Clone(start), refusal(message, notifyInvalidKEPayload)...), from)
		}()
		s := &Scanner{Address: conn.LocalAddr().String(), Timeout: 2 * time.Second, NATTraversal: marker}
		response, err := s.send(allProposals([]uint16{19}, nil), groupForKey([]uint16{19}))
		if err != nil {
			t.Fatalf("marker %v: %v", marker, err)
		}
		if _, found := response.findNotify(notifyInvalidKEPayload); !found {
			t.Errorf("marker %v: read %+v", marker, response)
		}
	}
}

// TestFirstWait: a nearby server is asked again sooner than a far one, and there is
// always time for three tries.
func TestFirstWait(t *testing.T) {
	for _, c := range []struct{ roundTrip, timeout, want time.Duration }{
		{0, 5 * time.Second, time.Second}, // not known yet
		{time.Millisecond, 5 * time.Second, 500 * time.Millisecond},
		{200 * time.Millisecond, 5 * time.Second, 800 * time.Millisecond},
		{2 * time.Second, 5 * time.Second, time.Second},
		{time.Millisecond, 300 * time.Millisecond, 100 * time.Millisecond},
	} {
		if got := (&Scanner{Timeout: c.timeout, roundTrip: c.roundTrip}).firstWait(); got != c.want {
			t.Errorf("%v away, timeout %v: %v, want %v", c.roundTrip, c.timeout, got, c.want)
		}
	}
}

// TestResendTimes: the repeats come soon at first and then further apart, and the
// wait as a whole is the timeout.
func TestResendTimes(t *testing.T) {
	t.Parallel()
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var arrived atomic.Int64
	go func() {
		for {
			if _, _, err := silent.ReadFrom(make([]byte, 65536)); err != nil {
				return
			}
			arrived.Add(1)
		}
	}()
	s := &Scanner{Address: silent.LocalAddr().String(), Timeout: 5 * time.Second, roundTrip: time.Millisecond} // sent at 0, 0.5, 1, 2 and 4 seconds
	started := time.Now()
	_, err = s.exchange(newSPI(), newSPI())
	if took := time.Since(started); !errors.Is(err, errNoAnswer) || took < s.Timeout || took > s.Timeout+time.Second {
		t.Errorf("%v after %v", err, took)
	}
	if arrived.Load() != 5 {
		t.Errorf("sent %d times, want 5", arrived.Load())
	}
}

// TestIKEv1AnswerLost: an IKEv1 answer that is lost is asked for again when there is
// reason to think that it was, and only then.
func TestIKEv1AnswerLost(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		resent bool
		want   bool
	}{{"packets are being lost", true, true}, {"nothing says so", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var first atomic.Value // when the first message came: all its tries are lost
			policy := serverPolicy{speaksIKEv1: true, acceptsIKEv1: true}
			started := time.Now()
			policy.alter = func(request, answer []byte) []byte {
				first.CompareAndSwap(nil, time.Now())
				if time.Since(first.Load().(time.Time)) < 280*time.Millisecond {
					return nil
				}
				return answer
			}
			s := &Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond, resent: c.resent}
			if _, enabled := s.checkIKEv1(); enabled != c.want {
				t.Errorf("enabled %v after %v, want %v", enabled, time.Since(started), c.want)
			}
		})
	}
}

// TestLostPacketsAreSentAgain: three times within the timeout, and a closed port is known
// at once.
func TestLostPacketsAreSentAgain(t *testing.T) {
	t.Parallel()
	var seen atomic.Int64
	policy := plainPolicy()
	policy.alter = func(request, answer []byte) []byte {
		if seen.Add(1) < 3 {
			return nil
		}
		return answer
	}
	s := &Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond}
	if _, err := s.send(allProposals([]uint16{19}, nil), groupForKey([]uint16{19})); err != nil || seen.Load() != 3 {
		t.Errorf("%v after %d", err, seen.Load())
	}

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := conn.LocalAddr().String()
	conn.Close()
	started := time.Now()
	s = &Scanner{Address: address, Timeout: 3 * time.Second}
	if _, err := s.send(allProposals([]uint16{19}, nil), groupForKey(nil)); err == nil || time.Since(started) > time.Second {
		if runtime.GOOS == "linux" { // others may not tell of a closed UDP port
			t.Errorf("%v after %v", err, time.Since(started))
		}
	}
}
