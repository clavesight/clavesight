// Package httpcheck makes one ordinary HTTPS request to a TLS server, to
// see whether it is a web server and whether it sends visitors somewhere
// else (an HTTP redirect).
//
// Why this matters: the TLS scan only covers the server it was given. A
// web site or SSL VPN portal often sends its visitors on to another server
// (for example vpn.example.com to gw2.example.com), and that server may
// offer different cryptography. The scanner package uses this check to
// report where the redirect points, and, with -follow-redirects, to scan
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

	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// Report is the result of the check.
type Report struct {
	// Requested is the address asked for, for example
	// "https://www.example.com/".
	Requested string `json:"requested"`

	// Status is the server's answer, for example "301 Moved Permanently"
	// or "200 OK". Empty if there was no HTTP answer.
	Status string `json:"status,omitempty"`

	// Location is where a redirect points, made into a full address if
	// the server gave only a path. Empty if the answer was not a redirect.
	Location string `json:"location,omitempty"`

	// LocationSource says how the redirect was given: "http" (an HTTP
	// redirect, which is certain), "meta-refresh" (a refresh tag in the
	// page, also certain) or "javascript" (a line of script in the page
	// that sets the address; the script is read, not run, so this is a
	// well-founded guess). See page.go.
	LocationSource string `json:"location_source,omitempty"`

	// RedirectNote says what was done about the redirect: scanned, or
	// why not. It is filled in by the scanner package, not here.
	RedirectNote string `json:"redirect_note,omitempty"`

	// HTTP3 is set if the server advertises HTTP/3 (which runs over QUIC):
	// the "Alt-Svc" header it sent, which names the port.
	HTTP3 string `json:"http3_advertised,omitempty"`
	// HTTP3Note says whether the advertised QUIC service was scanned, and
	// if not, why not (filled in by the scanner package).
	HTTP3Note string `json:"http3_note,omitempty"`

	// Problem says why the check failed, for example because the server
	// is not a web server.
	Problem string `json:"problem,omitempty"`
}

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
}

// Check makes the request and reports the answer.
func (c Checker) Check() *Report {
	report := &Report{Requested: requestedURL(c.Name, c.Port)}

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
	if net.ParseIP(c.Name) == nil {
		tlsConfig.ServerName = c.Name
	}

	client := &http.Client{
		Timeout: c.Timeout,
		Transport: &http.Transport{
			// Always connect to the address the scanner looked up, whatever
			// name is in the URL.
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: c.Timeout}, Config: tlsConfig}
				return dialer.DialContext(ctx, "tcp", c.Address)
			},
			DisableKeepAlives: true,
		},
		// Never follow redirects: we only want to see where they point.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	request, err := http.NewRequest(http.MethodGet, report.Requested, nil)
	if err != nil {
		report.Problem = err.Error()
		return report
	}
	request.Header.Set("User-Agent", "clavesight")

	response, err := client.Do(request)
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
	for _, service := range strings.Split(response.Header.Get("Alt-Svc"), ",") {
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
			report.LocationSource = SourceHTTP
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
	targetURL, err := url.Parse(target)
	if err != nil {
		return target
	}
	return baseURL.ResolveReference(targetURL).String()
}

// requestedURL writes the address to ask for: "https://name/", with the
// port added unless it is 443, the usual HTTPS port.
func requestedURL(name string, port string) string {
	host := name
	if net.ParseIP(name) != nil && net.ParseIP(name).To4() == nil {
		host = "[" + name + "]" // IPv6 addresses go in brackets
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
