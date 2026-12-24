// Package list is the list of subjects: the one place that names them. The
// code that scans imports it; the code that judges and draws is handed it
// (see subject.Set). Adding a check is a new package under internal/subject
// and one line here.
package list

import (
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/certfiles"
	"github.com/clavesight/clavesight/internal/subject/cryptopolicy"
	"github.com/clavesight/clavesight/internal/subject/disk"
	"github.com/clavesight/clavesight/internal/subject/dotnet"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
	"github.com/clavesight/clavesight/internal/subject/dtls"
	"github.com/clavesight/clavesight/internal/subject/goprog"
	"github.com/clavesight/clavesight/internal/subject/ike"
	"github.com/clavesight/clavesight/internal/subject/installed"
	"github.com/clavesight/clavesight/internal/subject/java"
	"github.com/clavesight/clavesight/internal/subject/libraries"
	"github.com/clavesight/clavesight/internal/subject/machinecerts"
	"github.com/clavesight/clavesight/internal/subject/macostls"
	"github.com/clavesight/clavesight/internal/subject/mssql"
	"github.com/clavesight/clavesight/internal/subject/nodejs"
	"github.com/clavesight/clavesight/internal/subject/openssh"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
	"github.com/clavesight/clavesight/internal/subject/openvpn"
	"github.com/clavesight/clavesight/internal/subject/oracle"
	"github.com/clavesight/clavesight/internal/subject/pptp"
	"github.com/clavesight/clavesight/internal/subject/quic"
	"github.com/clavesight/clavesight/internal/subject/schannel"
	"github.com/clavesight/clavesight/internal/subject/services"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
	"github.com/clavesight/clavesight/internal/subject/signingkeys"
	"github.com/clavesight/clavesight/internal/subject/ssh"
	"github.com/clavesight/clavesight/internal/subject/stackanswers"
	"github.com/clavesight/clavesight/internal/subject/tls"
	"github.com/clavesight/clavesight/internal/subject/truststore"
	"github.com/clavesight/clavesight/internal/subject/vnc"
	"github.com/clavesight/clavesight/internal/subject/vpn"
	"github.com/clavesight/clavesight/internal/subject/wincrypto"
	"github.com/clavesight/clavesight/internal/subject/winhttp"
)

// VNC and SQL Server come before TLS: they have a TLS report as well, and
// the first subject that is present gives the summary lines, so they (which
// cover the TLS report in them) must come first.
var servers = []subject.Server{
	vnc.Subject{},
	mssql.Subject{},
	tls.Subject{},
	ssh.Subject{},
	ike.Subject{},
	oracle.Subject{},
	pptp.Subject{},
}

// carriers are the protocols whose scan fills a TLS report: they have no
// part of the report of their own, so they are not in servers.
var carriers = []subject.Carrier{
	openvpn.Carrier{},
	quic.Carrier{},
	dtls.Carrier{},
}

// clients are the protocols that are subjects in listening mode, in report
// order. A subject has a Server and a Client when it has both sides.
var clients = []subject.Client{
	tls.ClientSubject{},
	ssh.ClientSubject{},
	ike.ClientSubject{},
}

// finders are the kinds of thing the disk search finds, in the order a file
// is offered to them and their items are listed.
var finders = []subject.Finder{
	libraries.Finder{},        // first: the libraries came before everything else the search finds
	java.InstallationFinder{}, // right after the libraries: the readiness parts keep this order
	java.LibraryFinder{},      // before dotnet and Go: the readiness parts keep this order
	dotnetprog.Finder{},       // before goprog: the readiness parts keep this order
	goprog.Finder{},
	openssh.ContainerFinder{},
}

// hosts are the subjects of the machine's report, in the order they are judged
// and their readiness parts listed. They are not collected in this order: the
// scan works that out from what each says it needs (subject.Needing).
var hosts = []subject.Host{
	installed.Subject{},
	signingkeys.Subject{},
	truststore.Subject{},
	disk.Subject{},
	cryptopolicy.Subject{},
	openssh.Server{},
	openssh.Client{},
	// The TLS and SSH answers, which the stacks' subjects give their parts to.
	stackanswers.NewTLS(),
	stackanswers.NewSSH(),
	vpn.Subject{},
	schannel.Subject{},
	dotnet.Subject{},
	winhttp.Subject{},
	macostls.Subject{},
	wincrypto.Subject{},
	// The machine's certificates come last: their readiness parts always
	// followed every other subject's.
	machinecerts.Subject{},
	certfiles.Subject{},
	servicesettings.Subject{},
	opensslsettings.Subject{},
	nodejs.Subject{},
	services.Subject{},
}

// All are all the subjects there are.
func All() subject.Set {
	return subject.Set{Servers: servers, Carriers: carriers, Clients: clients, Finders: finders, Hosts: hosts}
}
