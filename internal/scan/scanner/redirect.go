package scanner

// This file handles HTTP redirects. After scanning a plain TLS server on a
// port that usually carries HTTPS (see webPorts), or on any port if asked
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
	"net"
	"net/url"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/httpcheck"
)

// maxRedirects is how many redirects one scan follows, one after another,
// at most. Real sites rarely need more than two.
const maxRedirects = 3

// The values of Options.RedirectCheck.
const (
	// RedirectAuto makes the request only on the ports in webPorts. It is
	// the default (the empty string means the same).
	RedirectAuto = "auto"
	// RedirectOn makes the request on every port.
	RedirectOn = "on"
	// RedirectOff never makes it.
	RedirectOff = "off"
)

// webPorts are the TLS ports where web servers and VPN portals usually
// listen. Only here is the request made unless the user asks for it on
// every port: the request is harmless to a web server, but a service of
// another kind on an unusual port (syslog, a message broker, a printer)
// may log it, print it or complain. Leaving it out has a cost too, a
// redirect that is not seen, so the report says when it was skipped.
var webPorts = map[string]bool{
	"443": true, "444": true, "4433": true, "4443": true,
	"8443": true, "9443": true, "10443": true,
}

// notHTTPPorts are well-known TLS ports that never carry HTTPS, so there
// is no point asking them for a web page. They are skipped without a
// word in the report; any other port outside webPorts is skipped with a
// note saying how to check it.
var notHTTPPorts = map[string]bool{
	"465": true, "636": true, "853": true, "989": true, "990": true, "993": true,
	"995": true, "2484": true, "3269": true, "5061": true, "5223": true,
	// Not web servers either, and some would record or complain about the
	// request: AMQPS, Redis, syslog, MQTT and MongoDB.
	"5671": true, "6379": true, "6380": true, "6514": true, "8883": true,
	"4460": true, "27017": true, "10161": true, "10162": true, // and SNMP over TLS
}

// checkHTTPS makes the HTTPS request and, if the answer is a redirect,
// decides what to do about it: report it, or scan the server it points to.
// It is only called for plain TLS servers that accepted a handshake.
func checkHTTPS(report *netreport.Server, options Options, address string) {
	switch {
	case options.RedirectCheck == RedirectOff:
		return // the user asked for no request, so there is nothing to say
	case options.RedirectCheck == RedirectOn:
		// Every port, even one that is known not to be a web port.
	case webPorts[options.Port]:
		// A usual web port.
	case notHTTPPorts[options.Port]:
		return // mail, LDAP, syslog and the like: not worth a remark
	default:
		report.HTTPSNote = fmt.Sprintf("no web request made on port %s, which is not a usual web port, so a redirect would not be seen: use -redirect-check on to make it", options.Port)
		return
	}
	name := scannedName(options)
	check := httpcheck.Checker{Address: address, Name: name, Port: options.Port, Timeout: options.Timeout}.Check()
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
		check.RedirectNote = fmt.Sprintf("not scanned: use -follow-redirects to scan it too, or scan it separately (clavesight %s %s)", host, port)
	case !sameDomain(name, host):
		check.RedirectNote = fmt.Sprintf("not scanned: it is outside the domain %s, and only redirects within the scanned domain are followed; scan it separately if you are allowed to (clavesight %s %s)", domainOf(name), host, port)
	case contains(seen, host+" "+port):
		check.RedirectNote = "not scanned again: this server was already scanned earlier in this report (the redirects go round in a circle)"
	case len(options.visited) >= maxRedirects:
		check.RedirectNote = fmt.Sprintf("not scanned: %d redirects have already been followed, which is the most clavesight follows", maxRedirects)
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
	next.visited = seen

	scanned, err := Scan(next)
	if err != nil {
		report.HTTPS.RedirectNote = fmt.Sprintf("tried to scan it, but could not: %v", err)
		return
	}
	scanned.ProtocolDetection = "followed an HTTPS redirect from " + report.Target.Host + " port " + report.Target.Port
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

// scannedName is the name the scanned server was asked for: the -sni name
// if one was given, otherwise the host.
func scannedName(options Options) string {
	if options.ServerName != "" {
		return options.ServerName
	}
	return options.Host
}

// sameDomain says whether target belongs to the same domain as scanned
// (see domainOf), so a redirect to it may be followed. For an IP address,
// only the same address counts.
func sameDomain(scanned string, target string) bool {
	scanned = strings.ToLower(strings.TrimSuffix(scanned, "."))
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	if net.ParseIP(scanned) != nil || net.ParseIP(target) != nil {
		return scanned == target
	}
	domain := domainOf(scanned)
	return target == domain || strings.HasSuffix(target, "."+domain)
}

// domainOf gives the domain a scanned host name belongs to, for deciding
// which redirects to follow. It is the name with its first part removed
// (vpn.example.com belongs to example.com), but never shorter than two
// parts (example.com belongs to itself, so www.example.com is followed
// but example.net is not).
//
// There is no complete list here of names like co.uk, under which anyone
// can register a domain, so this errs on the safe side: if removing the
// first part would leave just two parts ending in a two-letter country
// code, the whole name is kept. So example.co.uk keeps its whole name
// (co.uk would be far too broad), and so does vpn.example.de (which
// therefore follows redirects to its own subdomains, but not to
// www.example.de). www.example.co.uk belongs to example.co.uk as
// expected. This sometimes follows fewer redirects than it could, but
// never strays into someone else's domain because of a country suffix.
//
// It cannot tell shared hosting names, where each customer gets a name
// under the provider's domain (app.azurewebsites.net, app.herokuapp.com).
// A server there that redirects to another customer's name under the same
// domain is followed. The redirect has to come from the server being
// scanned, so this needs that server's own help.
func domainOf(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return host
	}
	parent := parts[1:]
	if len(parent) == 2 && len(parent[1]) == 2 {
		return host // for example co.uk: too broad
	}
	return strings.Join(parent, ".")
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
