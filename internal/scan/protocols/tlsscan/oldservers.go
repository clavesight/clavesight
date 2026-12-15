package tlsscan

// Two things needed for old equipment, such as printers and network devices.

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

// speaksPlainHTTP asks for a web page without any encryption, and says
// whether the answer is a web server's. It is used only when every TLS
// handshake has failed, to explain why.
func (s *Scanner) speaksPlainHTTP() bool {
	// Services that start in plain text, or use their own connections, are
	// not asked.
	if s.Prepare != nil || s.Dial != nil {
		return false
	}
	conn, err := s.connect()
	if err != nil {
		return false
	}
	defer conn.Close()

	host := s.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 addresses go in brackets
	}
	request := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: clavesight\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		return false
	}
	start := make([]byte, 5)
	if _, err := io.ReadFull(conn, start); err != nil {
		return false
	}
	return string(start) == "HTTP/"
}
