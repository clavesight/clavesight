// Package collectors says what reads the facts of each host subject and finder from the
// machine.
//
// A subject (package subject) judges, draws and exports what is in a report. A
// collector fills that part of the report, and is a package of its own in this
// folder, with the subject's name. The report's types are all that the two
// share, so a program that only judges saved results needs no collector.
//
// A collector may also take part in the disk search (subject.Recogniser,
// subject.Searcher), be told what is running (subject.AfterRunning, subject.Started),
// say which ports to connect to (subject.Probing),
// or say which files are its own and take the packages that own them (subject.Filed,
// subject.Folders, subject.Owned, subject.Owning): the scan asks what Asked gives.
//
// A collector may use another collector: the certificate files leave out what the
// trust stores hold.
//
// A collector may use its own subject (the .NET Framework's note names the
// programs that its subject works out), but never the other way round.
package collectors

import (
	"github.com/clavesight/clavesight/internal/scan/host/collectors/certfiles"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/cryptopolicy"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/disk"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/dotnet"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/dotnetprog"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/gnutlssettings"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/goprog"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/java"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/kerberos"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/libraries"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/machinecerts"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/openssh"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/opensslsettings"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/schannel"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/services"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/servicesettings"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/signingkeys"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/vpn"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/wincrypto"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/winhttp"
	"github.com/clavesight/clavesight/internal/subject"
	certfilessubject "github.com/clavesight/clavesight/internal/subject/certfiles"
	cryptopolicysubject "github.com/clavesight/clavesight/internal/subject/cryptopolicy"
	disksubject "github.com/clavesight/clavesight/internal/subject/disk"
	dotnetsubject "github.com/clavesight/clavesight/internal/subject/dotnet"
	dotnetprogsubject "github.com/clavesight/clavesight/internal/subject/dotnetprog"
	gnutlssettingssubject "github.com/clavesight/clavesight/internal/subject/gnutlssettings"
	goprogsubject "github.com/clavesight/clavesight/internal/subject/goprog"
	javasubject "github.com/clavesight/clavesight/internal/subject/java"
	kerberossubject "github.com/clavesight/clavesight/internal/subject/kerberos"
	librariessubject "github.com/clavesight/clavesight/internal/subject/libraries"
	machinecertssubject "github.com/clavesight/clavesight/internal/subject/machinecerts"
	opensshsubject "github.com/clavesight/clavesight/internal/subject/openssh"
	opensslsettingssubject "github.com/clavesight/clavesight/internal/subject/opensslsettings"
	schannelsubject "github.com/clavesight/clavesight/internal/subject/schannel"
	servicessubject "github.com/clavesight/clavesight/internal/subject/services"
	servicesettingssubject "github.com/clavesight/clavesight/internal/subject/servicesettings"
	signingkeyssubject "github.com/clavesight/clavesight/internal/subject/signingkeys"
	truststoresubject "github.com/clavesight/clavesight/internal/subject/truststore"
	vpnsubject "github.com/clavesight/clavesight/internal/subject/vpn"
	wincryptosubject "github.com/clavesight/clavesight/internal/subject/wincrypto"
	winhttpsubject "github.com/clavesight/clavesight/internal/subject/winhttp"
)

// bySubject are the collectors, by the name of the host subject or finder each reads
// for. (No two have the same name: a test checks.)
var bySubject = map[string]any{
	cryptopolicysubject.Name:      cryptopolicy.Collector{},
	opensslsettingssubject.Name:   opensslsettings.Collector{},
	gnutlssettingssubject.Name:    gnutlssettings.Collector{},
	opensshsubject.ServerName:     openssh.Server{},
	opensshsubject.ClientName:     openssh.Client{},
	opensshsubject.ContainersName: openssh.Containers{},
	signingkeyssubject.Name:       signingkeys.Collector{},
	certfilessubject.Name:         certfiles.Collector{},
	machinecertssubject.Name:      machinecerts.Collector{},
	truststoresubject.Name:        truststore.Collector{},
	disksubject.Name:              disk.Collector{},
	dotnetsubject.Name:            dotnet.Collector{},
	dotnetprogsubject.Name:        dotnetprog.Collector{},
	goprogsubject.Name:            goprog.Collector{},
	javasubject.InstallationsName: java.Installations{},
	javasubject.LibraryName:       java.Libraries{},
	kerberossubject.Name:          kerberos.Collector{},
	librariessubject.Name:         libraries.Collector{},
	servicesettingssubject.Name:   servicesettings.Collector{},
	servicessubject.Name:          services.Collector{},
	schannelsubject.Name:          schannel.Collector{},
	vpnsubject.Name:               vpn.Collector{},
	wincryptosubject.Name:         wincrypto.Collector{},
	winhttpsubject.Name:           winhttp.Collector{},
}

// Named is a host subject or a finder: all that the table needs of one.
type Named interface{ Name() string }

// Asked gives what the scan asks about a host subject or a finder: its collector or,
// where there is none, the subject itself. That is one with nothing to read of its own:
// Node.js is found by the disk search, but how it was started matters.
func Asked(of Named) any {
	if collector, found := bySubject[of.Name()]; found {
		return collector
	}
	return of
}

// For gives what collects the facts of a host subject, or what a finder reads before
// the disk search. It is false for one with nothing to collect, whose facts another
// part of the scan puts in the report (the installed packages).
func For(of Named) (subject.Collecting, bool) {
	collecting, ok := Asked(of).(subject.Collecting)
	return collecting, ok
}
