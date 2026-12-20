package estate

// This file answers for what was seen on the network: a server scan, or a
// client that connected in listening mode.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// clientItem answers for a client, from what it offered.
func clientItem(subjects subject.Set, client *netreport.Client) Item {
	item := Item{Service: strings.ToUpper(client.Protocol)}
	item.summarised(subjects.ClientSummary(client))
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
