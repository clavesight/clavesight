package estate

// This file answers for what was seen on the network: a server scan, or a
// client that connected in listening mode.

import (
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/pqc"
)

// postQuantumGroups names the post-quantum groups in a TLS list.
func postQuantumGroups(groups []tlsreport.GroupReport) []string {
	names := []string{}
	for _, group := range groups {
		if pqc.HasKEM(group.Primitives) {
			names = append(names, group.Name)
		}
	}
	return names
}

// tlsAnswer answers for a TLS server scan (see tlsanswer.Answer).
func tlsAnswer(report *tlsreport.Report) (answer, why string) {
	answered := tlsanswer.Answer(report)
	return answered.Answer, answered.Why
}

// clientItem answers for a client, from what it offered.
func clientItem(subjects subject.Set, client *netreport.Client) Item {
	item := Item{Service: strings.ToUpper(client.Protocol)}
	answer, why := Unknown, "nothing it offered could be read"
	// The protocols that are subjects answer for themselves.
	for _, s := range subjects.Clients {
		if s.Present(client) {
			answered := s.Readiness(client)
			answer, why = answered.Answer, answered.Why
			if answered.Service != "" {
				item.Service = answered.Service
			}
			break
		}
	}
	item.Answer, item.Reasons = answer, []string{why}
	return item
}
