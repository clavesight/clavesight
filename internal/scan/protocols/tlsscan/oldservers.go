package tlsscan

// What Go's TLS client does not offer unless told to: cipher suites needed for
// old equipment, such as printers and network devices, and the newest group.
// Also how to recognise plain HTTP.

import (
	"crypto/tls"
	"io"
	"strings"
)

// EveryGoCipherSuite lists every cipher suite Go's TLS library can use for
// TLS 1.2 and older, including the ones it calls insecure.
//
// By default Go leaves out the old ones, among them all "RSA key exchange"
// suites. Some equipment offers nothing else, so an ordinary Go connection
// to it fails. A scanner must still be able to talk to such a server, so the
// ordinary connections this tool makes use this list. (It has no effect on
// TLS 1.3, and the newest suites are still preferred.)
func EveryGoCipherSuite() []uint16 {
	var ids []uint16
	for _, suite := range tls.CipherSuites() {
		ids = append(ids, suite.ID)
	}
	for _, suite := range tls.InsecureCipherSuites() {
		ids = append(ids, suite.ID)
	}
	return ids
}

// everyGoGroup lists every key exchange group Go's TLS library can use. By
// default it leaves out ML-KEM-1024 by itself, which is the only one accepted
// by a server set up for the American government's CNSA 2.0 rules. (Go ignores
// the order of this list and has its own.)
var everyGoGroup = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
	tls.CurveP384, tls.CurveP521, tls.X25519, tls.CurveP256,
}

// speaksPlainHTTP asks for a web page without any encryption, and says
// whether the answer is a web server's, and whether the web server says that
// the port is for HTTPS (nginx and Apache both do): then it is a TLS server
// that refused every handshake, not a plain HTTP one. It is used only when
// every TLS handshake has failed, to explain why.
func (s *Scanner) speaksPlainHTTP() (plain, httpsOnly bool) {
	// Services that start in plain text, or use their own connections, are
	// not asked.
	if s.Prepare != nil || s.Dial != nil {
		return false, false
	}
	conn, err := s.connect()
	if err != nil {
		return false, false
	}
	defer conn.Close()

	host := s.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 addresses go in brackets
	}
	request := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: clavesight\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		return false, false
	}
	start := make([]byte, 5)
	if _, err := io.ReadFull(conn, start); err != nil || string(start) != "HTTP/" {
		return false, false
	}
	// The rest of the answer, as far as it arrives at once.
	rest := make([]byte, 2048)
	n, _ := conn.Read(rest)
	text := strings.ToLower(string(rest[:n]))
	httpsOnly = strings.Contains(text, "sent to https port") || strings.Contains(text, "speaking plain http to an ssl-enabled")
	return !httpsOnly, httpsOnly
}
