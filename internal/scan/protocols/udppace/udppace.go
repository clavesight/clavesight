// Package udppace says how long to wait on a UDP server that may stay
// silent. It is shared by the scanners that run over UDP and have to give
// up on a server that has refused an offer by saying nothing (OpenVPN,
// DTLS). The IKE scanner takes from it only how soon to send again.
//
// Over UDP an unanswered packet is sent again after "resend", and a server
// that refuses an offer often says nothing at all (OpenVPN 2.6 drops the
// session without even acknowledging it; most DTLS servers drop a
// ClientHello they cannot use), so the scanner gives up when no answer has
// started "giveUp" after it sent. How long to wait depends on how far away
// the server is (see Pace): MaxResend is the longest resend and the one to
// use before the round trip is known.
package udppace

import "time"

const (
	// MaxResend is the longest wait before a resend, used for far or slow
	// servers and until the round trip time is known.
	MaxResend = time.Second

	minResend = 500 * time.Millisecond
	minGiveUp = 1500 * time.Millisecond
)

// Pace works out the two UDP waits from a round trip time measured on an
// opening exchange. A resend is due after four round trips (a server that
// is about to answer has had time to), and we give up after three resends'
// worth of silence, but never sooner than 1.5 seconds: a busy server can
// take a moment over a handshake, and wrongly deciding that it refused an
// offer would give a wrong report, while waiting a little too long only
// costs time. On a nearby server this makes a refused offer cost a second
// and a half instead of three. A far or slow one keeps the longest waits.
//
// The shortest resend is not shorter because each resend of a refused
// offer makes the server do its TLS work and write a log line again. With
// 250 ms, a scan of an OpenVPN 2.7 server (OPNsense) finished in 16 seconds
// instead of 48, but in two scans out of five the server then ignored a
// new connection for several seconds and the report lost results; with
// 500 ms, four scans out of four were complete.
func Pace(roundTrip time.Duration) (resend, giveUp time.Duration) {
	resend = min(max(4*roundTrip, minResend), MaxResend)
	giveUp = max(3*resend, minGiveUp)
	return resend, giveUp
}
