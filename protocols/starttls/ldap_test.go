package starttls

import (
	"bufio"
	"net"
	"testing"
)

// The answer Active Directory gives: every length written in four bytes.
func TestLDAPActiveDirectoryAnswer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		server.Read(make([]byte, 100))
		server.Write([]byte{
			0x30, 0x84, 0, 0, 0, 16, // an LDAP message
			0x02, 0x01, 0x01, // message number 1
			0x78, 0x84, 0, 0, 0, 7, // an extended response
			0x0a, 0x01, 0x00, // result: success
			0x04, 0x00, 0x04, 0x00, // two empty texts
		})
	}()
	if err := negotiateLDAP(client, bufio.NewReader(client)); err != nil {
		t.Fatal(err)
	}
}
