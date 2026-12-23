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
