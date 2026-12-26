package listener

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestEveryClientIsRead: a client subject that nothing reads for would never be filled
// in, and what is read must have a subject to judge and draw it. TLS is read by the
// listener itself.
func TestEveryClientIsRead(t *testing.T) {
	read := map[string]bool{ProtocolTLS: true}
	for _, stream := range streams {
		read[stream.Name()] = true
	}
	for _, datagram := range datagrams {
		read[datagram.Name()] = true
	}
	for _, client := range subjects.Clients {
		if !read[client.Name()] {
			t.Errorf("nothing reads %s clients: add it to streams or datagrams", client.Name())
		}
		delete(read, client.Name())
	}
	delete(read, netreport.ProtocolDTLS) // their reports are TLS ones
	delete(read, netreport.ProtocolVNC)
	delete(read, "openvpn")
	for name := range read {
		t.Errorf("%s clients are read, but no subject judges them", name)
	}
}
