package results

import (
	"fmt"
	"sort"
	"strings"
)

// FindAll picks every server, client or machine a person may mean by name
// from the newest records (as Latest returns them), for "-from file -target
// name". The name is matched without regard to case, against every way of
// naming the record (see Names). Several can match: one host on two ports or
// at two sites, or two kinds of client at one address, which no name could
// tell apart. It is an error if nothing matches, and the error lists what the
// file holds.
func FindAll(servers, clients, hosts []Record, name string) ([]Record, error) {
	wanted := strings.ToLower(strings.TrimSpace(name))
	if wanted == "" {
		return nil, fmt.Errorf("-target needs the name of a server, client or machine")
	}
	var matches []Record
	var all []string
	for _, group := range [][]Record{servers, clients, hosts} {
		for _, record := range group {
			all = append(all, Label(record))
			for _, candidate := range Names(record) {
				if strings.ToLower(candidate) == wanted {
					matches = append(matches, record)
					break
				}
			}
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no result is named %q; the newest results are for: %s", name, joinSorted(all))
	}
	return matches, nil
}

// Label names a record of any kind for people to read: ServerLabel,
// ClientLabel or HostLabel (a machine is shown as "host <name>", so it is
// clear what kind it is).
func Label(record Record) string {
	switch record.Kind {
	case KindServer:
		return ServerLabel(record)
	case KindClient:
		return ClientLabel(record)
	}
	return "host " + HostLabel(record)
}

// Names lists every name that -target accepts for a record. The first is
// the label shown in the lists of choices (see Label). A server also answers to
// "host:port" and to its host name alone when that is not ambiguous (see
// Find), a client to its IP address, and a machine to its host name and
// its machine ID.
func Names(record Record) []string {
	switch record.Kind {
	case KindServer:
		target := record.Server.Target
		return []string{ServerLabel(record), target.Host + ":" + target.Port.String(), target.Host}
	case KindClient:
		return []string{ClientLabel(record), record.Client.Client.IPAddress}
	case KindHost:
		return []string{"host " + HostLabel(record), HostLabel(record), record.Host.Machine.HostName, record.MachineID}
	}
	return nil
}

// joinSorted makes a list of labels for an error message, sorted and
// without repeats, so the message is the same each time.
func joinSorted(labels []string) string {
	sort.Strings(labels)
	out := labels[:0:0]
	for i, label := range labels {
		if i == 0 || label != labels[i-1] {
			out = append(out, label)
		}
	}
	return strings.Join(out, "; ")
}
