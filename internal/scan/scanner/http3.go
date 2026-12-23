package scanner

// This file handles HTTP/3. A web server tells browsers it also speaks
// HTTP/3 (which runs over QUIC, on UDP) with an Alt-Svc header in its
// answer, for example `Alt-Svc: h3=":443"; ma=86400`. The HTTPS request
// made after a TLS scan (redirect.go) reads that header. A browser that
// sees it may use QUIC from then on, and QUIC has its own TLS 1.3
// handshake, which can offer different key exchanges from the TCP one.
// So, unless Options.QUICCheck is QUICCheckOff, the advertised QUIC
// service is scanned too and its report put inside this one
// (Report.QUICScan), a service with summary lines of its own.
//
// The server advertises it itself, so there is no guessing and no wasted
// wait on a UDP port that may be silent. An advert for the same server
// (`h3=":443"`) is always followed. An advert that names another host
// (`h3="other.example.com:443"`) points elsewhere, like a redirect, so the
// rules for redirects apply: it is scanned only with --follow-redirects and
// only within the scanned domain (see sameDomain).

import (
	"fmt"
	"net"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// The values of Options.QUICCheck.
const (
	// QUICCheckOn scans an advertised HTTP/3 service. It is the default
	// (the empty string means the same).
	QUICCheckOn = "on"
	// QUICCheckOff never does.
	QUICCheckOff = "off"
)

// checkHTTP3 scans the QUIC service the HTTPS server advertised, if it
// did, and records what happened in report.HTTPS.HTTP3Note.
func checkHTTP3(report *netreport.Server, options Options) {
	if report.HTTPS == nil || report.HTTPS.HTTP3 == "" {
		return
	}
	check := report.HTTPS
	if options.QUICCheck == QUICCheckOff {
		check.HTTP3Note = "not scanned (--quic-check off)"
		return
	}

	name := scannedName(options)
	host, port, err := http3Target(check.HTTP3)
	switch {
	case err != nil:
		check.HTTP3Note = "not scanned: " + err.Error()
		return
	case host == "":
		// The same server: scan it under the name it was scanned with.
		host = options.Host
	case strings.EqualFold(host, name) || strings.EqualFold(host, options.Host):
		host = options.Host
	case !options.FollowRedirects:
		check.HTTP3Note = fmt.Sprintf("not scanned: it names another server; use --follow-redirects to scan it too, or scan it separately (clavesight --protocol quic %s %s)", host, port)
		return
	case !sameDomain(name, host):
		check.HTTP3Note = fmt.Sprintf("not scanned: it is outside the domain %s, and only servers within the scanned domain are followed; scan it separately if you are allowed to (clavesight --protocol quic %s %s)", domainOf(name), host, port)
		return
	}

	next := http3Options(options, host, port)
	if host == options.Host {
		// The machine that sent the advert, if the name leads to several.
		next.addresses = []string{report.Target.IPAddress}
	}
	scanned, scanErr := Scan(next)
	if scanErr != nil {
		check.HTTP3Note = fmt.Sprintf("tried to scan it, but could not: %v", scanErr)
		return
	}
	scanned.Service = netreport.HTTP3Service
	scanned.ProtocolDetection = "advertised by the HTTPS server on " + report.Target.Host + " port " + report.Target.Port.String() + " (Alt-Svc)"
	check.HTTP3Note = "scanned: see the QUIC report"
	report.QUICScan = scanned
}

// http3Options is how to scan an advertised service: as the web server was
// scanned, except where it is.
func http3Options(options Options, host, port string) Options {
	next := options
	next.Protocol = ProtocolQUIC
	next.advertisedQUIC = true
	next.Port = port
	if host != options.Host {
		// An advert says where the same site can also be reached. A browser
		// goes there but asks for the site it wanted, and the certificate must
		// be for that (RFC 7838, section 2.1).
		next.Host = host
		next.addresses = nil // another name: look it up
		next.ServerName = hostname.ToAskFor(scannedName(options))
	}
	return next
}

// http3Target reads the host and UDP port from an Alt-Svc h3 entry, such
// as `h3=":443"; ma=86400` (the same host, port 443) or
// `h3="quic.example.com:8443"`. host is empty for the same host.
func http3Target(advert string) (host string, port string, err error) {
	value, _, _ := strings.Cut(advert, ";") // drop parameters such as ma=
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "h3="))
	value = strings.Trim(value, `"`)
	host, port, err = net.SplitHostPort(value)
	if err != nil || port == "" {
		return "", "", fmt.Errorf("the advert %q could not be read", advert)
	}
	return strings.ToLower(host), port, nil
}
