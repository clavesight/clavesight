package httpreport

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

// The kinds of redirect, for Report.LocationSource.
const (
	SourceHTTP        = "http"
	SourceMetaRefresh = "meta-refresh"
	SourceJavaScript  = "javascript"
)

// SourceText describes how a redirect was found, for the text report and
// the CBOM, for example "an HTTP redirect".
func SourceText(source string) string {
	switch source {
	case SourceHTTP:
		return "an HTTP redirect"
	case SourceMetaRefresh:
		return "a meta refresh tag in the page"
	case SourceJavaScript:
		return "JavaScript in the page (read, not run, so a well-founded guess)"
	}
	return source
}
