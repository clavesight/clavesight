package scanner

// This file handles HTTP redirects. After scanning a plain TLS server on a
// port that usually carries HTTPS (see package tlsport), or on any port if asked
// (Options.RedirectCheck), the scanner makes one ordinary HTTPS request
// (see protocols/httpcheck).
// If the server sends visitors to another server, the report says where,
// because that other server may offer different cryptography. With
// Options.FollowRedirects, the other server is scanned too, as long as it
// belongs to the same domain (see sameDomain): a redirect can point
// anywhere, including servers that belong to someone else, and those
// should not be scanned without being asked.

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/tlsport"
	"github.com/clavesight/clavesight/internal/scan/protocols/httpcheck"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// maxRedirects is how many redirects one scan follows, one after another,
// at most. Real sites rarely need more than two.
const maxRedirects = 3

// The values of Options.RedirectCheck.
const (
	// RedirectAuto makes the request only on the usual web ports. It is
	// the default (the empty string means the same).
	RedirectAuto = "auto"
	// RedirectOn makes the request on every port.
	RedirectOn = "on"
	// RedirectOff never makes it.
	RedirectOff = "off"
)

// checkHTTPS makes the HTTPS request and, if the answer is a redirect,
// decides what to do about it: report it, or scan the server it points to.
// It is only called for plain TLS servers that accepted a handshake.
func checkHTTPS(report *netreport.Server, options Options, address string) {
	switch {
	case options.RedirectCheck == RedirectOff:
		return // the user asked for no request, so there is nothing to say
	case options.RedirectCheck == RedirectOn:
		// Every port, even one that is known not to be a web port.
	case tlsport.Lookup(options.Port).Web:
		// A usual web port.
	case tlsport.Lookup(options.Port).NeverHTTP:
		return // mail, LDAP, syslog and the like: not worth a remark
	default:
		report.HTTPSNote = fmt.Sprintf("no web request made on port %s, which is not a usual web port, so a redirect would not be seen: use --redirect-check on to make it", options.Port)
		return
	}
	name := scannedName(options)
	check := httpcheck.Checker{Address: address, Name: name, Port: options.Port, Timeout: options.Timeout, Via: options.Via}.Check()
	report.HTTPS = check
	if check.Location == "" {
		return // not a redirect
	}

	// The servers scanned so far in this chain of redirects, this one
	// included, to stop a circle of redirects being scanned twice.
	seen := append(append([]string{}, options.visited...), strings.ToLower(name)+" "+options.Port)

	host, port, note := redirectTarget(check.Location, name, options.Port)
	switch {
	case note != "":
		check.RedirectNote = note
	case !options.FollowRedirects:
		check.RedirectNote = fmt.Sprintf("not scanned: use --follow-redirects to scan it too, or scan it separately (clavesight %s %s)", host, port)
	case !sameDomain(name, host):
		check.RedirectNote = fmt.Sprintf("not scanned: it is outside the domain %s, and only redirects within the scanned domain are followed; scan it separately if you are allowed to (clavesight %s %s)", domainOf(name), host, port)
	case contains(seen, host+" "+port):
		check.RedirectNote = "not scanned again: this server was already scanned earlier in this report (the redirects go round in a circle)"
	case len(options.visited) >= maxRedirects:
		check.RedirectNote = fmt.Sprintf("not scanned: %d redirects have already been followed, which is the most Clavesight follows", maxRedirects)
	default:
		followRedirect(report, options, seen, host, port)
	}
}

// followRedirect scans the server a redirect points to, as plain TLS, and
// puts its report inside this one. seen lists the servers scanned so far
// in this chain of redirects.
func followRedirect(report *netreport.Server, options Options, seen []string, host, port string) {
	next := options
	next.Host = host
	next.Port = port
	next.Protocol = ProtocolTLS
	next.ServerName = "" // the redirect names the server, so use that name
	next.addresses = nil // another name: look it up
	if strings.EqualFold(host, scannedName(options)) {
		// Another port of the same server. It may have been scanned by its
		// address with the name given (--sni), and looking the name up could
		// lead to another machine.
		next.Host, next.ServerName = options.Host, options.ServerName
		next.addresses = scannedFirst(report.Target.IPAddress, options.addresses)
	}
	next.visited = seen

	scanned, err := Scan(next)
	if err != nil {
		report.HTTPS.RedirectNote = fmt.Sprintf("tried to scan it, but could not: %v", err)
		return
	}
	scanned.ProtocolDetection = "followed an HTTPS redirect from " + report.Target.Host + " port " + report.Target.Port.String()
	report.HTTPS.RedirectNote = "scanned: see the redirect target's report"
	report.RedirectScan = scanned
}

// redirectTarget reads the host and port a redirect points to. If the
// redirect should not be scanned whatever the options (it is not HTTPS,
// or it points back to the same server), note says why.
func redirectTarget(location string, scannedName string, scannedPort string) (host string, port string, note string) {
	target, err := url.Parse(location)
	if err != nil || target.Hostname() == "" {
		return "", "", "not scanned: the redirect address could not be read"
	}
	switch strings.ToLower(target.Scheme) {
	case "https":
	case "http":
		return "", "", "not scanned: the redirect goes to plain HTTP, which is not encrypted at all"
	default:
		return "", "", fmt.Sprintf("not scanned: the redirect goes to a %q address, not HTTPS", target.Scheme)
	}

	host = strings.ToLower(target.Hostname())
	port = target.Port()
	if port == "" {
		port = "443"
	}
	if host == strings.ToLower(scannedName) && port == scannedPort {
		return host, port, "the redirect stays on the same server (only the page changes), so there is nothing more to scan"
	}
	return host, port, ""
}

// scannedName is the name the scanned server was asked for: the --sni name
// if one was given, otherwise the host. A full DNS name may end in a dot, which
// the web addresses it is compared with do not have.
func scannedName(options Options) string {
	name := options.Host
	if options.ServerName != "" {
		name = options.ServerName
	}
	return strings.TrimSuffix(name, ".")
}

// sameDomain says whether target belongs to the same domain as scanned, so a
// redirect to it may be followed: both names must have the same registered
// domain (see registeredDomain). The same name is always the same domain.
// For an IP address, only the same address counts.
func sameDomain(scanned string, target string) bool {
	scanned = strings.ToLower(strings.TrimSuffix(scanned, "."))
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	if scanned == target {
		return true
	}
	if hostname.IsAddress(scanned) || hostname.IsAddress(target) {
		return false
	}
	domain := registeredDomain(scanned)
	return domain != "" && registeredDomain(target) == domain
}

// registeredDomain gives the part of a host name that one owner registered:
// example.com for vpn.example.com, example.co.uk for www.example.co.uk. It is
// "" for a name nobody can own alone, such as co.uk or a single word.
//
// Where the owner's part starts cannot be seen from the name itself, so this
// uses the Public Suffix List (https://publicsuffix.org), which is built into
// the program. The list also has many shared hosting providers, under which
// each customer's name is its own domain (app.herokuapp.com). A provider
// that is not on the list is treated as one owner.
func registeredDomain(host string) string {
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return domain
}

// domainOf is the domain to name in a message about a scanned host: its
// registered domain, or the whole name if it has none.
func domainOf(host string) string {
	if domain := registeredDomain(strings.ToLower(strings.TrimSuffix(host, "."))); domain != "" {
		return domain
	}
	return host
}

// contains says whether a list holds an item.
func contains(list []string, item string) bool {
	for _, x := range list {
		if x == item {
			return true
		}
	}
	return false
}
