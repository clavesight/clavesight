package hostscan

// This file connects to the services listening on this machine, with the
// network scanner, for the subjects that ask (subject.Probing). Which ports,
// and what to make of the results, is the subject's business.

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// probeTimeout is how long each connection and reply may take. The services
// are on this machine, so they answer at once or not at all.
const probeTimeout = 3 * time.Second

// probeServices connects to the listening services and records what each
// accepted. They are done one at a time, to be gentle with them.
func probeServices(report *hostreport.Report, processes *processreport.Result, pol *policy.Policy) {
	if processes == nil {
		report.Problems = append(report.Problems, "services were not checked: the running programs could not be read")
		return
	}
	check := &hostreport.ServiceCheck{Services: []hostreport.Service{}}
	for _, s := range list.All().Hosts {
		if probing, ok := s.(subject.Probing); ok {
			check.Services = append(check.Services, probing.Targets(*processes)...)
		}
	}
	for i := range check.Services {
		if service := &check.Services[i]; service.NotChecked == "" {
			probeService(service, report.Machine.HostName, pol)
		}
	}
	report.ServiceCheck = check
}

// probeService scans one port. The machine's name is sent as the server
// name first, as some servers answer only to a name, and if that gets
// nowhere the scan is made again without one.
func probeService(service *hostreport.Service, hostName string, pol *policy.Policy) {
	// failure is why the first attempt got nowhere: the second, without a
	// name, can fail only because it has none.
	var failure string
	fail := func(why string) {
		if failure == "" {
			failure = why
		}
	}
	for _, name := range []string{hostName, ""} {
		result, err := scanner.Scan(scanner.Options{
			Host: service.Address, Port: strconv.Itoa(service.Port), Protocol: service.Protocol, ServerName: name,
			Timeout: probeTimeout, Policy: pol,
			// Only this port: no web request, and no QUIC.
			RedirectCheck: scanner.RedirectOff, QUICCheck: scanner.QUICCheckOff,
			// Anything that greets as MySQL is left alone, unless it is
			// the database server itself, on loopback.
			StopAtMySQL: !service.IsMySQLServer,
		})
		switch {
		case errors.Is(err, scanner.ErrMySQLLeftAlone):
			// Not a second try either: that is one more counted connection.
			service.NotChecked = err.Error()
			return
		case err != nil:
			fail(err.Error())
			continue
		case result.TLS == nil:
			service.NotChecked = "not TLS (" + result.Service + ")"
			return
		case !acceptedAVersion(result):
			fail(refused(result))
			continue
		}
		service.Service, service.TLS = result.Service, result.TLS
		return
	}
	service.NotChecked = failure
}

// acceptedAVersion says whether the scan got as far as a TLS version.
func acceptedAVersion(result *netreport.Server) bool {
	for _, version := range result.TLS.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// refused says that no TLS version was accepted, with what the scan saw
// ("server replied 454 TLS currently unavailable").
func refused(result *netreport.Server) string {
	text := "no TLS connection was accepted"
	if len(result.TLS.Problems) == 0 {
		return text
	}
	seen := result.TLS.Problems[0]
	if _, after, found := strings.Cut(seen, "(results may be incomplete): "); found {
		return text + ": " + after
	}
	return text
}
