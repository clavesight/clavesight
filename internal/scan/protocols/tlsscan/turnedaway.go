package tlsscan

// This file is for a server that limits how fast one address may connect. A
// FortiGate, for example, answers about 25 quick connections, then hangs up on
// most of them without a word until they slow down.
//
// Hanging up is also how some servers refuse an offer (Windows does), and the
// end of every list in a scan is a refusal. Taken for one, being turned away
// makes a list too short: the report could say that a server accepts only
// post-quantum key exchange because the scan never got to the rest.
//
// To tell the two apart, the scan waits, makes the same offer again, and if
// that is hung up on as well, makes one the server has already answered.

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// errHungUp is errRefused for a server that ended the connection without an
// alert to say why.
var errHungUp = fmt.Errorf("%w: it hung up without saying why", errRefused)

// errTurnedAway means that the server went on hanging up, even on an offer it
// had answered before.
var errTurnedAway = errors.New("the server began to hang up on every connection, even for what it had answered before. " +
	"It, or a firewall in front of it, may be turning this address away for connecting too often: scan it again in a few minutes")

// errCutOff means that a connection to the server could be made at first, and then
// none any more.
var errCutOff = errors.New("no more connections to the server could be made, though earlier ones could. " +
	"It, or a firewall in front of it, may be blocking this address for connecting too often: scan it again in a few minutes")

// errGoneSilent is errCutOff over UDP, where there is no connection to be refused.
var errGoneSilent = errors.New("the server stopped answering, even what it had answered before. " +
	"It, or a firewall in front of it, may be ignoring this address for asking too often: scan it again in a few minutes")

// errUnreachable means that no connection got any answer, from the first one on.
var errUnreachable = errors.New("no connection to the server could be made. It may be switched off, or a firewall may be dropping connections to this port. " +
	"If it answered a moment ago, it may be blocking this address for connecting too often: scan it again in a few minutes")

// redialWaits are how long to wait before trying again to connect to a server that
// refuses the connection at once, as one that is starting again does.
var redialWaits = []time.Duration{1 * time.Second, 2 * time.Second}

// gentlePace is the least time between two connections to a server that has
// turned us away: slow enough for a FortiGate, which allows ten a second.
const gentlePace = 150 * time.Millisecond

// turnedAwayWaits are how long to wait before each new try.
var turnedAwayWaits = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}

// turnedAwayNote is added to a report when the scan had to slow down.
const turnedAwayNote = "The server, or a firewall in front of it, hung up on connections made quickly one after another, so the scan slowed down."

// mayBeTurnedAway says whether a failed probe could mean that: the server hung
// up, has answered another offer, and is not known to refuse in this way.
func (s *Scanner) mayBeTurnedAway(err error) bool {
	return errors.Is(err, errHungUp) && s.answeredOffer != nil && !s.refusesByHangingUp && !s.Datagram && s.blocked == nil
}

// askAgain finds out what a hang-up meant (see the top of this file), and
// gives the answer the offer gets in the end. If the server never answers
// again the scan stops, as it does for a server that says it has blocked us.
func (s *Scanner) askAgain(options clientHelloOptions) (*serverResponse, error) {
	usual := s.pace
	s.pace = gentlePace
	for _, wait := range turnedAwayWaits {
		time.Sleep(wait)
		response, err := s.probeOnce(options)
		if err == nil || !errors.Is(err, errHungUp) {
			s.turnedAway = s.turnedAway || err == nil || errors.Is(err, errRefused)
			return response, err
		}
		if _, known := s.probeOnce(*s.answeredOffer); known == nil {
			s.refusesByHangingUp = true
			s.pace = usual
			return nil, err
		}
	}
	s.blocked = errTurnedAway
	s.addProblem("SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: " + errTurnedAway.Error())
	return nil, &transportError{errTurnedAway}
}

// redial tries again when a connection could not be made to a server that has
// taken one before, or that says nothing at all (one that refuses the very first
// connection has given its answer). If that is no better the scan stops: every further offer would
// wait the whole timeout for nothing, which took minutes, and a firewall that counts
// attempts goes on blocking us for longer.
//
// A timeout is not waited after. It has been a wait already, in which the system
// asked for the connection several times.
func (s *Scanner) redial(dial func() (net.Conn, error), err error) (net.Conn, error) {
	if s.Datagram || !s.connected && !isSilence(err) {
		return nil, err
	}
	for _, wait := range redialWaits {
		silent := isSilence(err)
		if !silent {
			time.Sleep(wait)
		}
		var conn net.Conn
		if conn, err = dial(); err == nil {
			return conn, nil
		}
		if silent && isSilence(err) {
			break
		}
	}
	if !s.connected {
		s.blocked = errUnreachable
		s.addProblem(errUnreachable.Error() + " (" + err.Error() + ")")
		return nil, errUnreachable
	}
	s.blocked = errCutOff
	s.addProblem("SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: " + errCutOff.Error() + " (" + err.Error() + ")")
	return nil, errCutOff
}

// goneSilent finds out, over UDP, whether an offer that got no answer was refused in
// that way or the server has stopped answering at all. It makes an offer that the server
// has answered before, twice, as a packet can be lost. If neither is answered the
// scan stops: what follows would otherwise be read as refusals.
func (s *Scanner) goneSilent() bool {
	if s.answeredOffer == nil || s.blocked != nil {
		return false
	}
	for range 2 {
		if _, err := s.probeOnce(*s.answeredOffer); !isSilence(err) {
			return false
		}
	}
	s.blocked = errGoneSilent
	s.addProblem("SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: " + errGoneSilent.Error())
	return true
}

// versionsAfterRest tries the versions again, after a rest, for a server that
// hung up on every one. An earlier scan may have used up its patience.
func (s *Scanner) versionsAfterRest() (map[uint16]bool, map[uint16]*serverResponse) {
	time.Sleep(turnedAwayWaits[0])
	s.pace = gentlePace
	supported, answers := s.scanVersions()
	if s.turnedAway = len(supported) > 0; !s.turnedAway {
		s.pace = 0 // it was not that: most likely this is not a TLS server
	}
	return supported, answers
}

// keepPace waits, if it must, before the next connection is made.
func (s *Scanner) keepPace() {
	if s.pace > 0 {
		time.Sleep(s.pace - time.Since(s.lastConnection))
	}
	s.lastConnection = time.Now()
}

// addAnsweredGroup adds the group of the version check's answer to those
// found, if it is not there: the scan was stopped before it got that far, or the
// server stopped answering. Without it the list could look as if the server
// accepted only post-quantum groups.
func (s *Scanner) addAnsweredGroup(groups []tlsreport.GroupReport, answer *serverResponse) []tlsreport.GroupReport {
	if answer == nil {
		return groups
	}
	group, known := DescribeTLS13Group(answer.Hello.KeyShareGroup)
	if !known || slices.ContainsFunc(groups, func(g tlsreport.GroupReport) bool { return g.ID == group.ID }) {
		return groups
	}
	return append(groups, group)
}
