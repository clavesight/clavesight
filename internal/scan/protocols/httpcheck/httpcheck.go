// Package httpcheck makes one ordinary HTTPS request to a TLS server, to
// see whether it is a web server and whether it sends visitors somewhere
// else (an HTTP redirect).
//
// Why this matters: the TLS scan only covers the server it was given. A
// web site or SSL VPN portal often sends its visitors on to another server
// (for example vpn.example.com to gw2.example.com), and that server may
// offer different cryptography. The scanner package uses this check to
// report where the redirect points, and, with --follow-redirects, to scan
// that server too.
//
// The request is "GET /" over HTTP/1.1. The redirect itself is never
// followed here, and the server's certificate is not checked (the TLS scan
// already reports on the certificates).
package httpcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// Checker says which server to check.
type Checker struct {
	// Address is the IP address and port to connect to, for example
	// "192.0.2.10:443". (The scanner looks the name up once, so every
	// connection goes to the same machine.)
	Address string

	// Name is the host name to ask for: it is sent as the TLS server name
	// and in the HTTP Host header. It may be an IP address.
	Name string

	// Port is the TCP port, used to write the address asked for.
	Port string

	// Timeout is how long to wait for the connection and the answer.
	Timeout time.Duration

	// Via is how the connection is opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// Check makes the request and reports the answer.
func (c Checker) Check() *httpreport.Report {
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	report := &httpreport.Report{Requested: requestedURL(c.Name, c.Port)}

	// The TLS settings for the request. The certificate is not checked:
	// the TLS scan has already reported on it, and a self-signed or
	// expired certificate should not stop us seeing the redirect. Only
	// HTTP/1.1 is offered, to keep the conversation simple.
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"http/1.1"},
		CipherSuites:       tlsscan.EveryGoCipherSuite(), // for old equipment
	}
	tlsConfig.ServerName = hostname.ToAskFor(c.Name)

	// The request goes straight to the transport, not through an http.Client:
	// a client would follow redirects, and we only want to see where they
	// point. It would also throw away the whole answer, with its offer of
	// HTTP/3, if the address redirected to made no sense.
	transport := &http.Transport{
		// Always connect to the address the scanner looked up, whatever
		// name is in the URL.
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return connect.DialTLS(c.Via, c.Address, c.Timeout, tlsConfig)
		},
		DisableKeepAlives: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout) // for all of it, the page too
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, report.Requested, nil)
	if err != nil {
		report.Problem = err.Error()
		return report
	}
	request.Header.Set("User-Agent", "clavesight")

	response, err := transport.RoundTrip(request)
	if err != nil {
		report.Problem = explain(err)
		return report
	}
	defer response.Body.Close()
	// Read the start of the page, for redirects written in the page
	// itself (see page.go). A redirecting page is small; the limit stops
	// a large page using up memory.
	page, _ := io.ReadAll(io.LimitReader(response.Body, maxPageBytes))

	report.Status = response.Status
	for _, service := range strings.Split(strings.Join(response.Header.Values("Alt-Svc"), ","), ",") {
		if service = strings.TrimSpace(service); strings.HasPrefix(service, "h3=") {
			report.HTTP3 = service
			break
		}
	}

	// An HTTP redirect: 301, 302, 303, 307 or 308, with a Location
	// header. response.Location turns a bare path into a full address.
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		if location, err := response.Location(); err == nil {
			report.Location = location.String()
			report.LocationSource = httpreport.SourceHTTP
		}
		return report
	}

	// A normal page may still send the browser on, with a meta refresh
	// tag or a line of JavaScript.
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		if target, source := findPageRedirect(string(page)); target != "" {
			report.Location = absolute(report.Requested, target)
			report.LocationSource = source
		}
	}
	return report
}

// absolute turns an address found in a page, which may be only a path
// such as "/portal/", into a full address, as a browser would.
func absolute(base string, target string) string {
	baseURL, err := url.Parse(base)
	if err != nil {
		return target
	}
	targetURL, err := url.Parse(strings.TrimSpace(target)) // as a browser does
	if err != nil {
		return target
	}
	return baseURL.ResolveReference(targetURL).String()
}

// requestedURL writes the address to ask for: "https://name/", with the
// port added unless it is 443, the usual HTTPS port.
func requestedURL(name string, port string) string {
	host := hostname.WithoutZone(name)
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 addresses go in brackets
	}
	if port != "443" {
		host = host + ":" + port
	}
	return "https://" + host + "/"
}

// explain turns a failed request into a short reason for the report.
func explain(err error) string {
	var netError net.Error
	if errors.As(err, &netError) && netError.Timeout() {
		return "no HTTP answer in time (probably not a web server)"
	}
	return fmt.Sprintf("no HTTP answer (probably not a web server): %v", err)
}
