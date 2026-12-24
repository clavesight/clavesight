// Package collectors says what reads each host subject's facts from the machine.
//
// A subject (package subject) judges, draws and exports what is in a report. A
// collector fills that part of the report, and is a package of its own in this
// folder, with the subject's name. The report's types are all that the two
// share, so a program that only judges saved results needs no collector.
//
// A collector may also take part in the disk search (subject.Searcher) or be told
// what is running (subject.AfterRunning, subject.Started): the scan asks what Asked
// gives. It may use another collector: the certificate files leave out what the trust
// stores hold.
//
// A collector may use its own subject (the .NET Framework's note names the
// programs that its subject works out), but never the other way round.
package collectors

import (
	"github.com/clavesight/clavesight/internal/scan/host/collectors/certfiles"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/cryptopolicy"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/disk"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/dotnet"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/machinecerts"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/openssh"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/opensslsettings"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/schannel"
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
	machinecertssubject "github.com/clavesight/clavesight/internal/subject/machinecerts"
	opensshsubject "github.com/clavesight/clavesight/internal/subject/openssh"
	opensslsettingssubject "github.com/clavesight/clavesight/internal/subject/opensslsettings"
	schannelsubject "github.com/clavesight/clavesight/internal/subject/schannel"
	signingkeyssubject "github.com/clavesight/clavesight/internal/subject/signingkeys"
	truststoresubject "github.com/clavesight/clavesight/internal/subject/truststore"
	vpnsubject "github.com/clavesight/clavesight/internal/subject/vpn"
	wincryptosubject "github.com/clavesight/clavesight/internal/subject/wincrypto"
	winhttpsubject "github.com/clavesight/clavesight/internal/subject/winhttp"
)

// bySubject are the collectors, by the name of the subject each reads for.
var bySubject = map[string]subject.Collecting{
	cryptopolicysubject.Name:    cryptopolicy.Collector{},
	opensslsettingssubject.Name: opensslsettings.Collector{},
	opensshsubject.ServerName:   openssh.Server{},
	opensshsubject.ClientName:   openssh.Client{},
	signingkeyssubject.Name:     signingkeys.Collector{},
	certfilessubject.Name:       certfiles.Collector{},
	machinecertssubject.Name:    machinecerts.Collector{},
	truststoresubject.Name:      truststore.Collector{},
	disksubject.Name:            disk.Collector{},
	dotnetsubject.Name:          dotnet.Collector{},
	schannelsubject.Name:        schannel.Collector{},
	vpnsubject.Name:             vpn.Collector{},
	wincryptosubject.Name:       wincrypto.Collector{},
	winhttpsubject.Name:         winhttp.Collector{},
}

// Asked gives what the scan asks for more than Collect (subject.Searcher,
// subject.AfterRunning, subject.Started): what For gives or, for a subject with
// nothing to read of its own, the subject itself. Node.js is one: it is found by the
// disk search, but how it was started matters.
func Asked(host subject.Host) any {
	if collecting, found := For(host); found {
		return collecting
	}
	return host
}

// For gives what reads a host subject's facts: its collector or, where reading
// and judging are not yet apart, the subject itself. It is false for a subject
// with nothing to read, whose facts another part of the scan puts in the report
// (the installed packages).
func For(host subject.Host) (subject.Collecting, bool) {
	if collector, found := bySubject[host.Name()]; found {
		return collector, true
	}
	collecting, ok := host.(subject.Collecting)
	return collecting, ok
}
