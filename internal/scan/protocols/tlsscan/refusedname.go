package tlsscan

// This file is for a server that turns away a client asking for a site name
// (SNI) it does not know, and would talk to one that names none. Some answer with
// an alert that says so; others hang up, or say nothing. The name is often only
// what the user calls the machine, and the server's cryptography is the same
// without it, so the scan goes on with no name and the report says that it did.
//
// Servers written in Go (Caddy, Traefik) are harder to read. They choose the key
// exchange first and look for the certificate afterwards. Offered a group without
// a key they ask for the key, which looks like an answer, and only then refuse the
// name, with "internal error". Such a server is said to stall here. Its list of
// groups is right, but its refusal of TLS 1.2 may be about the name as well. Found
// with Caddy, 2026-12-25.
//
// The other way round cannot be helped from here: a server that insists on a name,
// scanned by its address. Only the user knows the name (see noHandshakeProblem).

import (
	"errors"
	"fmt"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// refusedNameNote is added to a report when the name had to be left out.
func refusedNameNote(name string) string {
	return fmt.Sprintf("The server refused every handshake that asked for the name %q, so the scan sent no name. "+
		"A client that uses this name would be refused. If the server goes by another, give it with --sni NAME.", name)
}

// versionsWithoutName tries the versions with no site name, for a server that
// accepted nothing with one. It gives nil if that makes no difference, and else
// the versions and answers of scanVersions, leaving the name out from then on.
// alpnNeeded says whether an application protocol had to be named as well.
//
// Two offers find out, for the two versions in real use: a server that is simply
// silent would otherwise be waited for once more for every version.
func (s *Scanner) versionsWithoutName() (supported map[uint16]bool, answers map[uint16]*serverResponse, alpnNeeded bool) {
	name := s.ServerName
	problemsBefore, group := len(s.problems), s.otherGroup
	s.ServerName, s.otherGroup = "", 0
	for _, s.alpn = range [][]string{nil, commonApplications} {
		silent := false
		for _, version := range []uint16{tlsreport.VersionTLS13, tlsreport.VersionTLS12} {
			ok, _, err := s.supportsVersion(version)
			if ok && s.stalls() == nil {
				supported, answers = s.scanVersions()
				return supported, answers, s.alpn != nil
			}
			silent = silent || inconclusive(err)
		}
		if silent {
			break // most likely nothing here speaks TLS: do not wait twice more
		}
	}
	s.ServerName, s.alpn, s.otherGroup = name, nil, group
	s.problems = s.problems[:problemsBefore] // do not list them twice
	return nil, nil, false
}

// stalls says whether a server agreed to TLS 1.3 only as far as asking for a key,
// and refuses once it has the key: it gives that refusal, or nil. Only a server
// that refused the usual offer is asked, as any other has gone further already.
func (s *Scanner) stalls() *alertError {
	if s.otherGroup == 0 || s.blocked != nil || s.Datagram {
		return nil
	}
	options := s.tls13Options()
	if len(options.KeyShares) == 0 {
		return nil // no key can be made for the group, so it can only ask again
	}
	var refusal *alertError
	if _, err := s.probe(options); !errors.As(err, &refusal) {
		return nil
	}
	return refusal
}

// noteStall says in the report what cannot be known of a server that stalls. If it
// refused TLS 1.2 for the same reason, nobody can say that it does not have it.
func (s *Scanner) noteStall(refusal *alertError) {
	why := "It may need a site name, which a scan by IP address does not send"
	if s.ServerName != "" {
		why = fmt.Sprintf("It may not know the name %q", s.ServerName)
	}
	s.addProblem("the server chose a TLS 1.3 key exchange, and then refused to go on, so its certificate and signature schemes " +
		"could not be read. " + why + ": give one it knows with --sni NAME")
	if s.refusedTLS12 != nil && s.refusedTLS12.description == refusal.description {
		s.addProblem(tlsreport.UnansweredTLS12 + " can be relied on, as the server refused it in the same way: it may accept that version all the same")
		s.incomplete = coverage.Add(s.incomplete, coverage.NoAnswer)
	}
}
