package tlsscan

// ALPN ("application-layer protocol negotiation") is how a TLS client says
// what it wants to talk once connected, such as "h2" for HTTP/2.
//
// The scanner normally sends none. A few servers refuse every handshake
// without one. So if a server accepts nothing at all, the scan is tried again naming the protocols below.

// commonApplications are the ALPN names offered to such a server.
var commonApplications = []string{
	"h2", "http/1.1", // web
	"ntske/1",                  // secure time (NTS key exchange)
	"dot",                      // DNS over TLS
	"mqtt",                     // MQTT
	"xmpp-client",              // XMPP over direct TLS
	"tds/8.0",                  // SQL Server strict mode
	"stun.turn",                // TURN
	"radius/1.0", "radius/1.1", // RADIUS over TLS
}

// alpnNote is added to a report when the names had to be sent.
const alpnNote = "The server refused every handshake that did not name an application protocol (ALPN), so the scan named common ones."
