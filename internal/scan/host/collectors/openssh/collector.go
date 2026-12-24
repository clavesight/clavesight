// Package openssh reads the settings of the machine's own OpenSSH into the report, for
// the subjects of package subject/openssh: the server's (server.go), with its host keys
// and certificates and the keys that can log in (authorizedkeys.go), and the client's
// (client.go). shared.go holds what both use. The OpenSSH of images and containers is
// still read by the subject's own package.
package openssh

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Server reads the OpenSSH servers, and Client the clients. They hold nothing.
type (
	Server struct{}
	Client struct{}
)

var (
	_ subject.Collecting = Server{}
	_ subject.Collecting = Client{}
)

// Collect finds each sshd and reads its settings, host keys, certificates
// and the keys that can log in.
func (Server) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	collectServers(report, root)
}

// Collect finds each ssh program and reads its settings.
func (Client) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	collectClients(report, root)
}
