package cbom

// This file connects the servers and clients seen on the network with the
// machines scanned with "clavesight host", so that "this server offers no ML-KEM" can
// be followed to "and it runs on a machine with OpenSSL 1.1.1".
//
// results.MatchHost decides which machine that is.
//
// The link is a "dependencies" entry from the server to the host, and a
// clavesight:runs-on property saying how it was matched.

import (
	"fmt"

	"github.com/clavesight/clavesight/internal/data/results"
)

// linkHosts adds those links. hosts must not be empty for there to be
// anything to do.
func (b *builder) linkHosts(servers, clients, hosts []results.Record) {
	if len(hosts) == 0 {
		return
	}
	linked := 0
	for _, record := range servers {
		target := record.Server.Target
		local := results.IsLocal(target.Host) || results.IsLocal(target.IPAddress)
		if b.linkHost("server:"+results.ServerKey(record), record, target.IPAddress, local, hosts) {
			linked++
		}
	}
	b.bom.Metadata.Properties = append(b.bom.Metadata.Properties,
		Property{"clavesight:servers-linked-to-hosts", fmt.Sprintf("%d of %d", linked, len(servers))})

	for _, record := range clients {
		address := record.Client.Client.IPAddress
		b.linkHost("client:"+results.ClientKey(record), record, address, results.IsLocal(address), hosts)
	}
}

// linkHost links one server or client (ref) to its machine, if it can be
// told which that is.
func (b *builder) linkHost(ref string, record results.Record, address string, local bool, hosts []results.Record) bool {
	match := results.MatchHost(record, address, local, hosts)
	if match.Host != nil {
		hostRef := "host:" + results.HostKey(*match.Host)
		b.dependsOn(ref, hostRef)
		b.addProperty(ref, Property{"clavesight:runs-on", hostRef + " (" + match.How + ")"})
		return true
	}
	if match.Why != "" {
		b.addProperty(ref, Property{"clavesight:runs-on", "not linked: " + match.Why})
	}
	return false
}
