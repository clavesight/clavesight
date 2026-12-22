// Package vpnconfig reads the settings of the VPN software on a machine:
// strongSwan (swanctl.conf, and its older ipsec.conf), Libreswan
// (ipsec.conf) and WireGuard (wg-quick, systemd-networkd and NetworkManager
// files). It only reads files: no program is run, nothing is changed, and
// private keys are never read, only whether a setting is there.
//
// The question it helps answer is the "harvest now, decrypt later" one:
// can traffic recorded today be decrypted once quantum computers exist?
// For IPsec that depends on whether the connection's key exchange always
// includes ML-KEM; for WireGuard, whether each peer has a pre-shared key
// mixed in.
package vpnconfig

// This file reads IKE proposals, the lists of algorithms an IPsec
// connection offers or accepts, as strongSwan and Libreswan write them.
//
// Both write a list of proposals separated by commas. Within a proposal:
//
//   - strongSwan joins algorithms with "-": "aes256gcm16-prfsha384-
//     ecp256-ke1_mlkem768". Several key exchanges in one proposal are
//     alternatives ("ecp256-mlkem768": either may be chosen). "keN_"
//     (N from 1 to 7) marks an additional key exchange (RFC 9370), done
//     after the first one; "keN_none" makes that round optional. The word
//     "default" stands for strongSwan's own default proposal.
//   - Libreswan joins kinds of algorithm with "-" and alternatives with
//     "+": "aes_gcm256-sha2_256-dh19+dh20". From 5.4 more kinds follow
//     ";": ";addke1=ml_kem_768" is an additional key exchange, and
//     "+none" in it makes the round optional. An older form puts the key
//     exchange alone after ";" ("aes-sha2;dh19").
//
// Only the key exchanges are taken out, because they alone decide the
// answer; the whole proposal is kept as written in the report.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// Proposal is one IKE proposal's key exchanges.
type Proposal struct {
	// KeyExchange are the first key exchange's alternatives, as written
	// ("ecp256", "dh19", "ml_kem_768"). Empty if the proposal names none,
	// so the software's default applies.
	KeyExchange []string
	// Additional are the additional key exchange rounds (RFC 9370), in
	// round order; each holds that round's alternatives, "none" included.
	Additional [][]string
	// Default is strongSwan's "default" proposal word, which adds its
	// built-in proposal.
	Default bool
}

// keyExchangeIDs maps the names both programs use for key exchanges to
// their IANA number (IKEv2 transform type 4). 0 means "none".
var keyExchangeIDs = map[string]int{
	// strongSwan's names (also accepted by Libreswan for MODP groups).
	"modp768": 1, "modp1024": 2, "modp1536": 5, "modp2048": 14, "modp3072": 15,
	"modp4096": 16, "modp6144": 17, "modp8192": 18,
	"modp1024s160": 22, "modp2048s224": 23, "modp2048s256": 24,
	"ecp192": 25, "ecp224": 26, "ecp256": 19, "ecp384": 20, "ecp521": 21,
	"ecp224bp": 27, "ecp256bp": 28, "ecp384bp": 29, "ecp512bp": 30,
	"curve25519": 31, "x25519": 31, "curve448": 32, "x448": 32,
	"mlkem512": 35, "mlkem768": 36, "mlkem1024": 37,
	// Libreswan's other names.
	"ml_kem_512": 35, "ml_kem_768": 36, "ml_kem_1024": 37,
	"ecp_256": 19, "ecp_384": 20, "ecp_521": 21,
	// Making a key exchange optional.
	"none": 0, "modpnone": 0, "dh0": 0,
}

// dhName matches Libreswan's "dhN" names, which give the number itself.
var dhName = regexp.MustCompile(`^dh([0-9]+)$`)

// KeyExchangeID gives the IANA number of a key exchange name, as strongSwan
// or Libreswan writes it; 0 for "none". The second result is false for a
// name that is not a key exchange.
func KeyExchangeID(name string) (int, bool) {
	name = strings.ToLower(name)
	if id, known := keyExchangeIDs[name]; known {
		return id, true
	}
	if m := dhName.FindStringSubmatch(name); m != nil {
		id, _ := strconv.Atoi(m[1])
		return id, true
	}
	return 0, false
}

// IsMLKEM says whether an IANA key exchange number is a post-quantum one.
func IsMLKEM(id int) bool { return catalogue.HasKEM(ikereport.DescribeKeyExchange(id).Primitives) }

// additionalRound matches strongSwan's "keN_name".
var additionalRound = regexp.MustCompile(`^ke([1-7])_(.+)$`)

// ParseProposals parses an IKE proposals value the way the named software
// reads it ("strongSwan" or "Libreswan"). ipsec.conf's final "!", which
// means "no default proposals", is not part of a proposal.
func ParseProposals(software, value string) []Proposal {
	if software == "Libreswan" {
		return ParseLibreswan(value)
	}
	return ParseStrongSwan(strings.TrimSuffix(value, "!"))
}

// ParseStrongSwan reads a strongSwan proposals value ("aes256-sha256-
// ecp256-ke1_mlkem768, default"). A trailing "!" (ipsec.conf's "use only
// these") is removed by the caller.
func ParseStrongSwan(value string) []Proposal {
	proposals := []Proposal{}
	for _, text := range strings.Split(value, ",") {
		text = strings.ToLower(strings.TrimSpace(text))
		if text == "" {
			continue
		}
		if text == "default" {
			proposals = append(proposals, Proposal{Default: true})
			continue
		}
		proposal := Proposal{}
		for _, word := range strings.Split(text, "-") {
			if m := additionalRound.FindStringSubmatch(word); m != nil {
				round, _ := strconv.Atoi(m[1])
				proposal.addRound(round, m[2])
				continue
			}
			if _, isKeyExchange := KeyExchangeID(word); isKeyExchange {
				proposal.KeyExchange = append(proposal.KeyExchange, word)
			}
		}
		proposals = append(proposals, proposal)
	}
	return proposals
}

// addRound adds an algorithm to an additional key exchange round, making
// room for the rounds before it (rounds may be skipped).
func (p *Proposal) addRound(round int, name string) {
	for len(p.Additional) < round {
		p.Additional = append(p.Additional, []string{})
	}
	p.Additional[round-1] = append(p.Additional[round-1], name)
}

// ParseLibreswan reads a Libreswan ike= value ("aes_gcm256-sha2_256-dh19+dh20,
// aes;addke1=ml_kem_768").
func ParseLibreswan(value string) []Proposal {
	proposals := []Proposal{}
	for _, text := range strings.Split(value, ",") {
		text = strings.ToLower(strings.TrimSpace(text))
		if text == "" {
			continue
		}
		proposal := Proposal{}
		parts := strings.Split(text, ";")
		// The first part: kinds of algorithm joined by "-", each a list of
		// alternatives joined by "+". The kind whose names are all key
		// exchanges is the key exchange.
		for _, kind := range strings.Split(parts[0], "-") {
			if names := strings.Split(kind, "+"); allKeyExchanges(names) {
				proposal.KeyExchange = names
			}
		}
		for _, part := range parts[1:] {
			name, list, typed := strings.Cut(part, "=")
			switch {
			case !typed:
				// The older form: ";dh19" is the key exchange.
				if names := strings.Split(part, "+"); allKeyExchanges(names) {
					proposal.KeyExchange = names
				}
			case name == "ke":
				proposal.KeyExchange = strings.Split(list, "+")
			case strings.HasPrefix(name, "addke"):
				round, err := strconv.Atoi(strings.TrimPrefix(name, "addke"))
				if err != nil || round < 1 || round > 7 {
					continue
				}
				for _, algorithm := range strings.Split(list, "+") {
					proposal.addRound(round, algorithm)
				}
			}
		}
		proposals = append(proposals, proposal)
	}
	return proposals
}

// allKeyExchanges says whether every name in the list is a key exchange.
func allKeyExchanges(names []string) bool {
	for _, name := range names {
		if _, isKeyExchange := KeyExchangeID(name); !isKeyExchange || name == "" {
			return false
		}
	}
	return len(names) > 0
}

// RequiresMLKEM says whether every way a proposal can be agreed includes
// ML-KEM: either every first key exchange it allows is ML-KEM, or one of
// its additional rounds allows only ML-KEM (no "none", nothing classical).
// A proposal naming no key exchange, or strongSwan's default one, does not.
func (p Proposal) RequiresMLKEM() bool { return p.Requires(IsMLKEM) }

// Requires is RequiresMLKEM for the key exchanges that count: those whose
// IANA number counts says yes to.
func (p Proposal) Requires(counts func(id int) bool) bool {
	if p.Default {
		return false
	}
	return only(p.KeyExchange, counts) ||
		slices.ContainsFunc(p.Additional, func(round []string) bool { return only(round, counts) })
}

// RequiresMLKEMFirst says whether every first key exchange the proposal
// allows is ML-KEM, so no additional round is needed for it.
func (p Proposal) RequiresMLKEMFirst() bool {
	return !p.Default && only(p.KeyExchange, IsMLKEM)
}

// Prefers says whether a key exchange that counts is what the proposal asks for
// first: it is the first of the first exchanges, or the first of an additional
// round's, even if the round may be skipped.
func (p Proposal) Prefers(counts func(id int) bool) bool {
	first := func(names []string) bool {
		if len(names) == 0 {
			return false
		}
		id, _ := KeyExchangeID(names[0])
		return counts(id)
	}
	return first(p.KeyExchange) || slices.ContainsFunc(p.Additional, first)
}

// OffersMLKEM says whether the proposal names ML-KEM anywhere.
func (p Proposal) OffersMLKEM() bool {
	for _, list := range append([][]string{p.KeyExchange}, p.Additional...) {
		for _, name := range list {
			if id, _ := KeyExchangeID(name); IsMLKEM(id) {
				return true
			}
		}
	}
	return false
}

// only says whether a list of alternatives is not empty and holds nothing but
// key exchanges that count.
func only(names []string, counts func(id int) bool) bool {
	for _, name := range names {
		if id, _ := KeyExchangeID(name); !counts(id) {
			return false
		}
	}
	return len(names) > 0
}

// AllKeyExchanges lists every key exchange name the proposals use, once
// each, in the order first seen, without "none".
func AllKeyExchanges(proposals []Proposal) []string {
	seen := map[string]bool{}
	names := []string{}
	for _, p := range proposals {
		for _, list := range append([][]string{p.KeyExchange}, p.Additional...) {
			for _, name := range list {
				if id, _ := KeyExchangeID(name); id == 0 || seen[name] {
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}
