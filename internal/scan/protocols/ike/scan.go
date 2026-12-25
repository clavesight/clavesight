package ike

// This file runs the IKE scan. It is the place to start reading.
//
// IKE is how IPsec VPNs (including Windows Always On VPN and RRAS) set up
// their keys. It runs over UDP: port 500 normally, or port 4500 when NAT
// traversal is in use.
//
// THE TRICK
//
// Like the TLS scanner, we make many attempts, each offering a narrow
// choice. To see whether the server accepts an offer, we propose it with
// one key exchange group, but deliberately send our key for a DIFFERENT
// group. The rules (RFC 7296 section 1.2) then make the server answer:
//
//	INVALID_KE_PAYLOAD  "your offer is fine, but send a key for my group"
//	                    = the offer is ACCEPTED
//	NO_PROPOSAL_CHOSEN  = the offer is NOT accepted
//
// This means we never need to create real keys for each group (including
// the large post-quantum ones), and the server never sets up any state.
//
// The steps, in order (see Scan):
//
//  1. Is anyone answering in IKEv2?
//  2. Which key exchange groups are accepted?
//  3. Which encryption, PRF and integrity algorithms are accepted? (Each is
//     tested alongside a group found in step 2.)
//  4. Which post-quantum additional key exchanges (ML-KEM) are accepted?
//  5. If ML-KEM is accepted: is it required? (Offer no ML-KEM at all.) If
//     not, does a client that prefers it get it? (Offer both.)
//  6. One real offer of everything, to see what the server picks and which
//     signature hashes and features it announces.
//  7. Does the server still speak the deprecated IKEv1?

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/scan/protocols/udppace"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Scanner holds the settings for scanning one IKE server.
type Scanner struct {
	// Address is the "ip:port" to send to.
	Address string

	// Timeout is how long to wait for each answer, in total, including
	// re-sends (UDP messages can be lost).
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way

	// NATTraversal must be true for port 4500. Messages on that port start
	// with four zero bytes (the "non-ESP marker", RFC 3948).
	NATTraversal bool

	// problems collects things that went wrong, for the report.
	problems []string

	// incomplete says why the scan did not finish (package coverage).
	incomplete []string

	// heard is set once anything came back.
	heard bool

	// answered is set once the server gave a proper answer to an offer, and cutOff
	// once it had gone silent after that (see send).
	answered bool
	cutOff   bool

	// roundTrip is the shortest time an answer has taken, 0 until there is one, and
	// resent is set once an answer came only after the message was sent again, which
	// shows that packets are being lost (or held back).
	roundTrip time.Duration
	resent    bool

	// lost is set by acceptsAsGiven when an offer got no answer.
	lost bool

	// addedLost counts the offers tried again with ML-KEM added that got no
	// answer, and addedAnswered is set once one did (see accepts).
	addedLost     int
	addedAnswered bool
}

// addedLostLimit is how many of those offers may be lost before no more are
// made. Each costs the whole timeout, and there is one for every algorithm
// refused, so a server that drops them would take minutes to scan.
const addedLostLimit = 2

// errCutOff means that the server answered at first and then nothing any more.
var errCutOff = errors.New("the server stopped answering, even what it had answered before. " +
	"It, or a firewall in front of it, may be ignoring this address for asking too often: scan it again in a few minutes")

// errNoAnswer means the server did not answer at all.
var errNoAnswer = errors.New("no answer")

// errKeptAsking means the server never went past asking for a cookie, so it
// did not say what it thinks of the offer.
var errKeptAsking = errors.New("the server kept asking for a cookie")

// cookieTries is how many times one offer is sent to a server that asks for a
// cookie each time. Two is the usual number. A third is for a server that has
// just changed the secret its cookies are made from, or for several servers
// behind one address, each with its own.
const cookieTries = 3

// Scan scans the server and returns the report. Problems along the way are
// listed in the report's "problems" field rather than stopping the scan.
func (s *Scanner) Scan() *ikereport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	report := &ikereport.Report{
		IKEv1:                  "not detected",
		KeyExchange:            []ikereport.AlgorithmReport{},
		PostQuantumKeyExchange: []ikereport.AlgorithmReport{},
		Encryption:             []ikereport.AlgorithmReport{},
		PRF:                    []ikereport.AlgorithmReport{},
		Integrity:              []ikereport.AlgorithmReport{},
		SignatureHashes:        []ikereport.AlgorithmReport{},
		Features:               []string{},
		Notes: []string{
			"The authentication method (certificate or pre-shared key) and the server's certificate are sent encrypted, so Clavesight does not see them.",
		},
	}

	s.scanIKEv2(report)

	// Step 7: IKEv1.
	if s.cutOff {
		report.IKEv1 = "not checked, as the server stopped answering"
	} else if description, enabled := s.checkIKEv1(); description != "" {
		report.IKEv1 = description
		report.IKEv1Detected = enabled
	}

	report.Silent = !s.heard
	report.Incomplete = s.incomplete
	report.Problems = s.problems
	if report.Problems == nil {
		report.Problems = []string{}
	}
	return report
}

// scanIKEv2 runs steps 1 to 6.
func (s *Scanner) scanIKEv2(report *ikereport.Report) {
	// Step 1: is anyone answering in IKEv2? Offer everything we know.
	response, err := s.send(allProposals(allGroupIDs(), nil), groupForKey(nil))
	if err != nil {
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
		if errors.Is(err, errKeptAsking) {
			s.addProblem("the server answered in IKEv2, but only to ask for a cookie again and again, so nothing about it could be tested")
			return
		}
		s.addProblem("no IKEv2 answer: the port may be closed or filtered, or the server may ignore unknown peers (" + err.Error() + ")")
		return
	}
	if response.MajorVersion != 2 {
		s.addProblem("the server answered the IKEv2 request in IKE version 1, so it does not support IKEv2")
		return
	}
	report.IKEv2Supported = true

	// Step 2: key exchange groups, one at a time.
	supportedGroups := []uint16{}
	unanswered := []string{} // the ML-KEM exchanges whose offer got no answer
	lostGroups := 0          // the offers of any group that got none
	for _, group := range ikereport.FirstExchanges() {
		s.lost = false
		if s.accepts(allProposals([]uint16{group.ID}, nil), []uint16{group.ID}) {
			report.KeyExchange = append(report.KeyExchange, ikereport.Describe(group))
			supportedGroups = append(supportedGroups, group.ID)
		} else if s.lost {
			lostGroups++
			if catalogue.HasKEM(group.Primitives) {
				unanswered = append(unanswered, group.Name)
			}
		}
	}
	if len(supportedGroups) == 0 {
		// If the offer of everything in step 1 was refused as well, the
		// server cannot be counted as supporting IKEv2.
		if _, refused := response.findNotify(notifyNoProposalChosen); refused {
			report.IKEv2Supported = false
			report.IKEv2Refused = true
			s.addProblem("the server answered in IKEv2 but accepted nothing offered, so no IKEv2 algorithms are listed")
			return
		}
		s.incomplete = coverage.Add(s.incomplete, coverage.NotTested)
		if lostGroups > 0 {
			// ML-KEM is mostly used after a first exchange (step 4), which needs a
			// group to start from. One of those lost may have been it, so nothing is
			// known of any ML-KEM, whatever was said about it as a first exchange.
			for _, pq := range ikereport.PostQuantumKeyExchanges {
				if !slices.Contains(unanswered, pq.Name) {
					unanswered = append(unanswered, pq.Name)
				}
			}
			s.addUnanswered(unanswered)
		}
		if !s.cutOff { // which has been said, and explains it better
			s.addProblem("the server accepted none of the key exchange groups tested, so its other algorithms could not be tested")
		}
		return
	}

	// For the remaining tests, offer ALL the accepted groups. A server may
	// allow an algorithm with some groups only (for example AES-GCM with
	// ECP-384, and AES-CBC with MODP-2048), so offering just one group would
	// miss algorithms.

	// Step 3: encryption, PRF and integrity, one at a time. AEAD
	// encryption (GCM, CCM, ChaCha20) must go in a proposal without an
	// integrity algorithm; the others need one.
	for _, e := range ikereport.EncryptionAlgorithms {
		p := proposal{Transforms: []transform{{Type: transformEncryption, ID: e.ID, KeyBits: e.KeyBits}}}
		p.Transforms = append(p.Transforms, transformsOf(transformPRF, ikereport.PRFAlgorithms)...)
		if !e.AEAD {
			p.Transforms = append(p.Transforms, transformsOf(transformIntegrity, ikereport.IntegrityAlgorithms)...)
		}
		p.Transforms = append(p.Transforms, transformsOf(transformKeyExchange, groupsByID(supportedGroups))...)
		if s.accepts([]proposal{p}, supportedGroups) {
			report.Encryption = append(report.Encryption, ikereport.Describe(e))
		}
	}
	for _, prf := range ikereport.PRFAlgorithms {
		if s.accepts(proposalsWith(supportedGroups, []ikereport.Algorithm{prf}, ikereport.IntegrityAlgorithms, nil), supportedGroups) {
			report.PRF = append(report.PRF, ikereport.Describe(prf))
		}
	}
	for _, integrity := range ikereport.IntegrityAlgorithms {
		// Integrity only applies to non-AEAD encryption, so offer only
		// the non-AEAD proposal.
		p := proposalsWith(supportedGroups, ikereport.PRFAlgorithms, []ikereport.Algorithm{integrity}, nil)[1]
		if s.accepts([]proposal{p}, supportedGroups) {
			report.Integrity = append(report.Integrity, ikereport.Describe(integrity))
		}
	}

	// Step 4: post-quantum additional key exchanges, one at a time.
	for _, pq := range ikereport.PostQuantumKeyExchanges {
		extra := []transform{{Type: transformAdditional1, ID: pq.ID}}
		s.lost = false
		if s.accepts(proposalsWith(supportedGroups, ikereport.PRFAlgorithms, ikereport.IntegrityAlgorithms, extra), supportedGroups) {
			report.PostQuantumKeyExchange = append(report.PostQuantumKeyExchange, ikereport.Describe(pq))
		} else if s.lost && !slices.Contains(unanswered, pq.Name) {
			unanswered = append(unanswered, pq.Name)
		}
	}
	// Some servers (Windows is one) ignore the post-quantum part of an
	// offer and accept it whatever it says. So offer an exchange that does
	// not exist: if that is accepted too, the results above mean nothing.
	if len(report.PostQuantumKeyExchange) > 0 {
		madeUp := []transform{{Type: transformAdditional1, ID: madeUpExchange}}
		s.lost = false
		if s.accepts(proposalsWith(supportedGroups, ikereport.PRFAlgorithms, ikereport.IntegrityAlgorithms, madeUp), supportedGroups) {
			report.PostQuantumKeyExchange = []ikereport.AlgorithmReport{}
			report.Notes = append(report.Notes, "The server ignores the post-quantum part of an offer (it also accepted a key exchange that does not exist), so no post-quantum support is counted.")
		} else if s.lost {
			// Not known which kind of server this is. A lost packet must
			// never make a server look protected.
			for _, pq := range report.PostQuantumKeyExchange {
				if !slices.Contains(unanswered, pq.Name) {
					unanswered = append(unanswered, pq.Name)
				}
			}
			report.PostQuantumKeyExchange = []ikereport.AlgorithmReport{}
			report.Notes = append(report.Notes, "The server accepted offers of post-quantum key exchange, but did not answer the check that it reads that part of an offer (some servers ignore it), so none is counted. Another scan may settle it.")
		}
	}
	if len(unanswered) > 0 {
		// Without this, silence would look like "no" (see Readiness).
		s.addUnanswered(unanswered)
	}
	if !report.AcceptsMLKEM() && len(unanswered) == 0 {
		report.Notes = append(report.Notes, "No post-quantum (ML-KEM) key exchange is offered.")
	}

	// Step 5: whether ML-KEM is required. A server that merely accepts it
	// lets a client use a classical exchange alone, so see which of the two a
	// client that prefers ML-KEM gets (preference.go).
	if report.AcceptsMLKEM() {
		report.PostQuantumRequired = s.requiresMLKEM(supportedGroups)
		if required := report.PostQuantumRequired; required != nil && !*required {
			report.PostQuantumPreferred = s.prefersMLKEM(report, supportedGroups)
		}
	}

	// Step 6: one real offer, to see the server's own choice and the
	// features it announces.
	s.realOffer(report, supportedGroups)
}

// addUnanswered notes the post-quantum exchanges whose offers got no answer.
func (s *Scanner) addUnanswered(names []string) {
	s.addProblem(ikereport.UnansweredPostQuantum + " (" + strings.Join(names, ", ") + "), so they may or may not be supported")
}

// classicalFirst splits the accepted first exchanges, keeping their order,
// into Diffie-Hellman groups and ML-KEM.
func classicalFirst(supportedGroups []uint16) (classical, mlkem []uint16) {
	for _, group := range groupsByID(supportedGroups) {
		if catalogue.HasKEM(group.Primitives) {
			mlkem = append(mlkem, group.ID)
		} else {
			classical = append(classical, group.ID)
		}
	}
	return classical, mlkem
}

// requiresMLKEM offers every accepted Diffie-Hellman group with no ML-KEM
// at all. Only an explicit refusal shows that ML-KEM is required: it returns
// nil, for "not known", if the answer is lost or is some other error, so
// that a lost packet never makes a server look protected.
func (s *Scanner) requiresMLKEM(supportedGroups []uint16) *bool {
	yes, no := true, false
	classical, _ := classicalFirst(supportedGroups)
	if len(classical) == 0 {
		return &yes
	}
	response, err := s.send(allProposals(classical, nil), groupForKey(classical))
	if err == nil {
		if _, found := response.findNotify(notifyInvalidKEPayload); found || response.Chosen != nil {
			return &no
		}
		if _, found := response.findNotify(notifyNoProposalChosen); found {
			return &yes
		}
	}
	s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
	s.addProblem("could not check whether ML-KEM is required: the offer without it got no clear answer")
	return nil
}

// realOfferGroups is how many groups realOffer tries at most. One is
// usually enough; the others are for a server that refuses its first
// group once it is given a real key (see realOffer).
const realOfferGroups = 3

// realOffer sends a genuine offer of everything, with a real public key for
// a group the server accepts, and records what comes back.
//
// The earlier tests send a dummy key, and a server that likes the offer
// but not the key's group says so (INVALID_KE_PAYLOAD) without looking
// further. A server can agree to a group and still be unable to use it:
// strongSwan in FIPS mode lists Curve25519 but cannot make an X25519 key,
// and answers a real offer with NO_PROPOSAL_CHOSEN. So if the first
// accepted group is refused, the next one is tried, up to realOfferGroups,
// and a note says which groups failed.
func (s *Scanner) realOffer(report *ikereport.Report, supportedGroups []uint16) {
	var response *ikeResponse
	refused := []string{}
	tried := 0
	// Diffie-Hellman groups first: an ML-KEM key makes a message that some
	// networks only carry in pieces.
	classical, mlkemGroups := classicalFirst(supportedGroups)
	for _, group := range append(classical, mlkemGroups...) {
		keyData := realKey(group)
		if keyData == nil {
			continue // a group we cannot make a key for
		}
		if tried == realOfferGroups {
			break
		}
		tried++

		key := keyExchangeChoice{group, keyData}
		proposals := allProposals([]uint16{group}, nil)
		answer, err := s.send(proposals, key)
		if err == nil && answer.Chosen == nil && !s.dropsAdded() {
			// The server may insist on a post-quantum key exchange as well.
			answer, err = s.send(withPostQuantum(proposals), key)
		}
		if err != nil {
			s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
			if !s.cutOff { // which has been said
				s.addProblem("the full offer got no answer: " + err.Error())
			}
			return
		}
		if answer.Chosen != nil {
			response = answer
			break
		}
		refused = append(refused, nameOf(ikereport.FirstExchanges(), transform{Type: transformKeyExchange, ID: group}))
	}

	if tried == 0 {
		s.incomplete = coverage.Add(s.incomplete, coverage.NotTested)
		s.addProblem("could not make a key for any accepted group, so the server's own choice and announced features were not checked")
		return
	}
	if response == nil {
		s.incomplete = coverage.Add(s.incomplete, coverage.NotTested)
		s.addProblem("the server did not accept the full offer, so its own choice and announced features were not checked")
		return
	}
	if len(refused) > 0 {
		report.Notes = append(report.Notes, refusedGroupsNote(refused))
	}

	// What did the server pick?
	choice := &ikereport.ServerChoiceReport{}
	for _, t := range response.Chosen.Transforms {
		switch t.Type {
		case transformEncryption:
			choice.Encryption = nameOf(ikereport.EncryptionAlgorithms, t)
		case transformPRF:
			choice.PRF = nameOf(ikereport.PRFAlgorithms, t)
		case transformIntegrity:
			choice.Integrity = nameOf(ikereport.IntegrityAlgorithms, t)
		case transformKeyExchange:
			choice.KeyExchange = nameOf(ikereport.FirstExchanges(), t)
		}
	}
	report.ServerChoice = choice

	// Signature hashes (RFC 7427): a list of 2-byte numbers.
	if hashes, found := response.findNotify(notifySignatureHashAlgorithms); found {
		report.Features = append(report.Features, "signature authentication with negotiated hash algorithms (RFC 7427)")
		for i := 0; i+1 < len(hashes.Data); i += 2 {
			id := uint16(hashes.Data[i])<<8 | uint16(hashes.Data[i+1])
			if h, known := ikereport.FindAlgorithm(ikereport.SignatureHashes, id, 0); known {
				report.SignatureHashes = append(report.SignatureHashes, ikereport.Describe(h))
			} else {
				report.SignatureHashes = append(report.SignatureHashes, ikereport.AlgorithmReport{Name: fmt.Sprintf("unknown hash %d", id), ID: int(id)})
			}
		}
	}

	report.CertificateRequested = response.CertificateRequests > 0
	report.CertificateAuthoritiesRequested = response.CertificateAuthorities
	if report.CertificateRequested && len(report.SignatureHashes) == 0 {
		report.Notes = append(report.Notes,
			"The server asks for certificates but did not list signature hash algorithms; it may only support legacy RSA signatures, which use SHA-1.")
	}

	// Other features.
	if _, found := response.findNotify(notifyFragmentationSupported); found {
		report.Features = append(report.Features, "IKE fragmentation (RFC 7383)")
	}
	if _, found := response.findNotify(notifyIntermediateExchangeAllow); found {
		report.Features = append(report.Features, "intermediate exchange (RFC 9242, needed for post-quantum key exchange)")
	}
	if _, found := response.findNotify(notifyUsePPK); found {
		report.Features = append(report.Features, "post-quantum preshared keys (RFC 8784)")
	}
}

// ---------------------------------------------------------------------------
// Building offers
// ---------------------------------------------------------------------------

// keyExchangeChoice is the key exchange value we send: a group, and the
// public value for it.
type keyExchangeChoice struct {
	Group uint16
	Data  []byte
}

// proposalsWith builds our usual pair of proposals, using the given
// groups, PRFs and integrity algorithms, every encryption algorithm, and
// any extra transforms (used for post-quantum key exchange):
//
//	proposal 1: AEAD encryption, PRFs, groups          (no integrity)
//	proposal 2: other encryption, PRFs, integrity, groups
func proposalsWith(groups []uint16, prfs []ikereport.Algorithm, integrity []ikereport.Algorithm, extra []transform) []proposal {
	first := proposal{}
	first.Transforms = append(first.Transforms, transformsOf(transformEncryption, aeadOnly(ikereport.EncryptionAlgorithms))...)
	first.Transforms = append(first.Transforms, transformsOf(transformPRF, prfs)...)
	first.Transforms = append(first.Transforms, transformsOf(transformKeyExchange, groupsByID(groups))...)
	first.Transforms = append(first.Transforms, extra...)

	second := proposal{}
	second.Transforms = append(second.Transforms, transformsOf(transformEncryption, nonAEADOnly(ikereport.EncryptionAlgorithms))...)
	second.Transforms = append(second.Transforms, transformsOf(transformPRF, prfs)...)
	second.Transforms = append(second.Transforms, transformsOf(transformIntegrity, integrity)...)
	second.Transforms = append(second.Transforms, transformsOf(transformKeyExchange, groupsByID(groups))...)
	second.Transforms = append(second.Transforms, extra...)

	return []proposal{first, second}
}

// allProposals offers every algorithm we know, with the given groups.
func allProposals(groups []uint16, extra []transform) []proposal {
	return proposalsWith(groups, ikereport.PRFAlgorithms, ikereport.IntegrityAlgorithms, extra)
}

// allGroupIDs returns the number of every group we know.
func allGroupIDs() []uint16 {
	ids := []uint16{}
	for _, g := range ikereport.FirstExchanges() {
		ids = append(ids, g.ID)
	}
	return ids
}

// groupsByID turns group numbers back into algorithm entries.
func groupsByID(ids []uint16) []ikereport.Algorithm {
	result := []ikereport.Algorithm{}
	for _, id := range ids {
		if g, found := ikereport.FindAlgorithm(ikereport.FirstExchanges(), id, 0); found {
			result = append(result, g)
		}
	}
	return result
}

// groupForKey picks the group for our deliberately mismatched key: one that
// is NOT among the groups being offered. MODP-2048 is used where possible,
// then ECP-256, then any other group we know. The public value is random
// bytes of the right size; the server rejects the mismatch before looking at
// them.
func groupForKey(offered []uint16) keyExchangeChoice {
	// Only Diffie-Hellman groups: an ML-KEM value would make the message
	// too large to cross some networks in one piece.
	candidates := []uint16{14, 19}
	for _, group := range ikereport.KeyExchangeGroups {
		candidates = append(candidates, group.ID)
	}
	for _, candidate := range candidates {
		if !containsID(offered, candidate) {
			data := make([]byte, keyExchangeSize(candidate))
			_, _ = rand.Read(data)
			data[0] &= 0x7f // keep a MODP value below the prime
			return keyExchangeChoice{candidate, data}
		}
	}
	// The server accepts every group we know, so name one from the numbers
	// set aside for private use, which cannot be among those offered.
	return keyExchangeChoice{privateUseGroup, make([]byte, 256)}
}

// madeUpExchange is a key exchange number from the range set aside for
// private use, which no real server will recognise.
const madeUpExchange = 60000

// privateUseGroup is a group number reserved for private use (RFC 7296).
const privateUseGroup = 1024

// refusedGroupsNote says which groups the server agreed to but then
// refused a genuine key for (see realOffer).
func refusedGroupsNote(groups []string) string {
	if len(groups) == 1 {
		return "The server accepts " + groups[0] + " when offered, but refused a genuine key for it, so a client that offers only that group cannot connect (strongSwan in FIPS mode does this with Curve25519)."
	}
	return "The server accepts " + strings.Join(groups, ", ") + " when offered, but refused a genuine key for each, so a client that offers only those groups cannot connect (strongSwan in FIPS mode does this with Curve25519)."
}

// realKeyExchange makes a genuine public value for the first group in the
// list we can make one for. It returns a nil value if there is none.
func realKeyExchange(groups []uint16) (uint16, []byte) {
	for _, group := range groups {
		if data := realKey(group); data != nil {
			return group, data
		}
	}
	return 0, nil
}

// mlkem512Key is an ML-KEM-512 public key, which Go's standard library
// cannot make. It was made once with OpenSSL 3.5, and its private half was
// never saved:
//
//	openssl genpkey -algorithm ML-KEM-512 |
//	    openssl pkey -pubout -outform DER | tail -c 800
//
// Sending the same one every time is safe: the scan never finishes the key
// exchange, so no secret is agreed with it.
//
//go:embed mlkem512.pub
var mlkem512Key []byte

// realKey makes a genuine public value for one group, or returns nil if
// we cannot make one for it (Curve448 and the Brainpool curves, which Go's
// standard library does not have).
func realKey(group uint16) []byte {
	switch group {
	case 35: // ML-KEM-512
		return mlkem512Key
	case 36: // ML-KEM-768
		if key, err := mlkem.GenerateKey768(); err == nil {
			return key.EncapsulationKey().Bytes()
		}
	case 37: // ML-KEM-1024
		if key, err := mlkem.GenerateKey1024(); err == nil {
			return key.EncapsulationKey().Bytes()
		}
	case 31: // Curve25519
		if key, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
			return key.PublicKey().Bytes()
		}
	case 19, 20, 21: // NIST curves: IKE sends x and y without the leading 0x04
		curves := map[uint16]ecdh.Curve{19: ecdh.P256(), 20: ecdh.P384(), 21: ecdh.P521()}
		if key, err := curves[group].GenerateKey(rand.Reader); err == nil {
			return key.PublicKey().Bytes()[1:]
		}
	case 2, 5, 14, 15, 16, 17, 18:
		// For these MODP groups any value between 1 and the prime
		// is a valid public value, and the primes start with 64 one
		// bits, so a random value with the top bit cleared will do.
		data := make([]byte, keyExchangeSize(group))
		_, _ = rand.Read(data)
		data[0] &= 0x7f
		return data
	}
	return nil
}

// ---------------------------------------------------------------------------
// Sending and receiving
// ---------------------------------------------------------------------------

// accepts reports whether the server accepts the proposals, using the
// mismatched-key trick described at the top of this file. offeredGroups
// are the groups in the proposals, so the key can avoid them.
//
// A server may insist on a post-quantum additional key exchange, and then
// refuses any offer without one. So a refused offer is tried once more with
// ML-KEM included. (Putting both in one message would make it too large to
// cross some networks in one piece.)
func (s *Scanner) accepts(proposals []proposal, offeredGroups []uint16) bool {
	if s.acceptsAsGiven(proposals, offeredGroups) {
		return true
	}
	if hasPostQuantum(proposals) {
		return false
	}
	if s.dropsAdded() {
		s.lost = true
		return false
	}
	lostBefore := s.lost
	s.lost = false
	accepted := s.acceptsAsGiven(withPostQuantum(proposals), offeredGroups)
	if s.lost {
		s.addedLost++
	} else {
		s.addedAnswered = true
	}
	s.lost = s.lost || lostBefore
	return accepted
}

// dropsAdded says whether the server seems to drop every offer with ML-KEM
// added, so that sending another would only cost the wait.
func (s *Scanner) dropsAdded() bool {
	return !s.addedAnswered && s.addedLost >= addedLostLimit
}

// hasPostQuantum reports whether the proposals already offer a post-quantum
// additional key exchange.
func hasPostQuantum(proposals []proposal) bool {
	for _, p := range proposals {
		for _, t := range p.Transforms {
			if t.Type == transformAdditional1 {
				return true
			}
		}
	}
	return false
}

// withPostQuantum returns copies of the proposals with every post-quantum
// additional key exchange added.
func withPostQuantum(proposals []proposal) []proposal {
	result := []proposal{}
	for _, p := range proposals {
		copied := proposal{Transforms: append([]transform{}, p.Transforms...)}
		copied.Transforms = append(copied.Transforms, transformsOf(transformAdditional1, ikereport.PostQuantumKeyExchanges)...)
		result = append(result, copied)
	}
	return result
}

// acceptsAsGiven sends exactly these proposals and reads the answer.
func (s *Scanner) acceptsAsGiven(proposals []proposal, offeredGroups []uint16) bool {
	response, err := s.send(proposals, groupForKey(offeredGroups))
	if err != nil {
		s.lost = true
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
		s.addProblem("some IKEv2 offers got no answer, so results may be incomplete")
		return false
	}
	if _, found := response.findNotify(notifyInvalidKEPayload); found {
		return true
	}
	if _, found := response.findNotify(notifyNoProposalChosen); found {
		return false
	}
	if response.Chosen != nil {
		return true // accepted outright
	}
	for _, n := range response.Notifies {
		if n.Type < 16384 { // numbers below 16384 are errors
			s.addProblem(fmt.Sprintf("the server answered some offers with IKEv2 error %d", n.Type))
		}
	}
	return false
}

// send makes an offer and returns the answer. When a server that has answered says
// nothing, it can be refusing the offer in that way, or a packet can be lost, or it
// may have stopped answering us at all, as strongSwan does for a while after several
// scans. To tell, it is asked again what every scan starts with. If that gets no
// answer either, the scan stops: each further offer would wait the whole timeout, and
// there are dozens.
func (s *Scanner) send(proposals []proposal, key keyExchangeChoice) (*ikeResponse, error) {
	if s.cutOff {
		return nil, errCutOff
	}
	response, err := s.ask(proposals, key)
	if err == nil {
		s.answered = true
		return response, nil
	}
	if s.answered && unheard(err) {
		if _, err := s.ask(allProposals(allGroupIDs(), nil), groupForKey(nil)); unheard(err) {
			s.cutOff = true
			s.incomplete = coverage.Add(s.incomplete, coverage.Blocked)
			s.addProblem("SCAN STOPPED EARLY, SO THE RESULTS ARE INCOMPLETE: " + errCutOff.Error())
			return nil, errCutOff
		}
	}
	return nil, err
}

// unheard says whether an error is that nothing came back: silence, or word from the
// network that nobody listens there now.
func unheard(err error) bool {
	var network net.Error
	return errors.Is(err, errNoAnswer) || errors.As(err, &network)
}

// ask sends one IKE_SA_INIT request and returns the parsed answer. If the
// server asks for a cookie, it sends the request again with the cookie and
// everything else, the nonce included, unchanged (RFC 7296, section 2.6).
// Libreswan makes its cookies from the nonce, and asks for ever if it changes.
func (s *Scanner) ask(proposals []proposal, key keyExchangeChoice) (*ikeResponse, error) {
	request := ikeRequest{
		InitiatorSPI:     newSPI(),
		Proposals:        proposals,
		KeyExchangeGroup: key.Group,
		KeyExchangeData:  key.Data,
		Nonce:            newNonce(),
	}

	for attempt := 0; attempt < cookieTries; attempt++ {
		reply, err := s.exchange(buildIKEv2Request(request), request.InitiatorSPI)
		if err != nil {
			return nil, err
		}
		s.heard = true // even if it makes no sense
		response, err := parseIKEv2Message(reply)
		if err != nil {
			return nil, err
		}

		cookie, found := response.findNotify(notifyCookie)
		if !found {
			return response, nil
		}
		request.Cookie = cookie.Data // try again with the cookie
	}
	return nil, errKeptAsking
}

// checkIKEv1 sends the IKEv1 probes and describes the answer. The
// description is "" if there was no IKEv1 answer; enabled is true only if
// the server accepted a proposal.
func (s *Scanner) checkIKEv1() (description string, enabled bool) {
	for _, offer := range ikev1Offers {
		cookie := newSPI()
		reply, err := s.exchange(buildIKEv1Probe(cookie, offer), cookie)
		if errors.Is(err, errNoAnswer) && (s.resent || description != "") {
			// Usually silence is how a server without IKEv1 answers. But here packets
			// are being lost, or the server has just answered in IKEv1.
			reply, err = s.exchange(buildIKEv1Probe(cookie, offer), cookie)
		}
		if err != nil {
			break // silence: do not wait again for each further offer
		}
		s.heard = true
		answer, accepted := describeIKEv1Reply(reply)
		if accepted {
			return answer, true
		}
		if answer == "" {
			break
		}
		description = answer
	}
	return description, false
}

// exchange sends a message and waits for the reply that belongs to it
// (identified by our SPI in its first 8 bytes). UDP messages can be lost, so it is
// sent again after a wait that suits how far away the server is (firstWait), then
// after the same wait, twice that, four times that, and so on until the timeout. The
// first repeats come soon because a lost packet is the usual reason, and the later
// ones slow down because a server may be limiting how often it answers.
func (s *Scanner) exchange(message []byte, spi []byte) ([]byte, error) {
	conn, err := connect.Dial(s.Via, "udp", s.Address, s.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sent := message
	if s.NATTraversal {
		message = append([]byte{0, 0, 0, 0}, message...)
	}

	started := time.Now()
	deadline := started.Add(s.Timeout)
	wait := s.firstWait()
	buffer := make([]byte, 65536)
	for attempt := 0; time.Now().Before(deadline); attempt++ {
		if _, err := conn.Write(message); err != nil {
			return nil, err
		}
		if attempt > 1 {
			wait *= 2
		}
		until := time.Now().Add(wait)
		if deadline.Before(until.Add(wait / 4)) {
			until = deadline // too little time is left for another try to be worth it
		}
		if err := conn.SetReadDeadline(until); err != nil {
			return nil, err
		}

		// Read until our reply arrives or the wait runs out. Anything
		// else (for example a late reply to an earlier attempt) is
		// ignored.
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					break // wait over: send again
				}
				return nil, err // for example "connection refused": port closed
			}
			reply := buffer[:n]
			if s.NATTraversal {
				if len(reply) < 4 || !bytes.Equal(reply[:4], []byte{0, 0, 0, 0}) {
					continue
				}
				reply = reply[4:]
			}
			if len(reply) >= 8 && bytes.Equal(reply[:8], spi) && !isRequest(reply, sent) {
				if attempt > 0 {
					s.resent = true // and which message this answers is not known, so no time is taken
				} else if taken := max(time.Since(started), time.Millisecond); s.roundTrip == 0 || taken < s.roundTrip {
					s.roundTrip = taken
				}
				return append([]byte{}, reply...), nil
			}
		}
	}
	return nil, errNoAnswer
}

// firstWait is how long to wait for an answer before a message is sent again: at most
// a third of the timeout, so that there is time for three tries.
func (s *Scanner) firstWait() time.Duration {
	resend := udppace.MaxResend // until something is known of the distance
	if s.roundTrip > 0 {
		resend, _ = udppace.Pace(s.roundTrip)
	}
	return min(resend, s.Timeout/3)
}

// isRequest says whether what came back is a request and not a reply: our own
// message, returned by something that echoes whatever it is sent, or any other
// IKEv2 message without the response flag. Read as a reply, our own offer would
// look like a server that accepts everything, ML-KEM included. IKEv1 has no
// such flag, so there only our own message is known for what it is.
func isRequest(reply, sent []byte) bool {
	return bytes.Equal(reply, sent) || len(reply) >= 28 && reply[17]>>4 == 2 && reply[19]&flagResponse == 0
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// nameOf names a transform the server chose.
func nameOf(list []ikereport.Algorithm, t transform) string {
	if a, found := ikereport.FindAlgorithm(list, t.ID, t.KeyBits); found {
		return a.Name
	}
	return fmt.Sprintf("unknown algorithm %d", t.ID)
}

// containsID reports whether a list of numbers contains the given number.
func containsID(list []uint16, id uint16) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

// addProblem notes a problem for the report, once.
func (s *Scanner) addProblem(problem string) {
	for _, existing := range s.problems {
		if existing == problem {
			return
		}
	}
	s.problems = append(s.problems, problem)
}
