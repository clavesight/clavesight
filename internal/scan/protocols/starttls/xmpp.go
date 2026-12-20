package starttls

// XMPP (Jabber) client connections, RFC 6120 section 5, and server-to-server
// connections (port 5269), which differ only in the namespace the stream
// is opened with ("jabber:server") and the name we give as the sender.
//
// XMPP is written in XML. The client opens a "stream" naming the domain it
// wants, the server lists its features, the client asks for STARTTLS, and
// the server answers "proceed" or "failure".
//
// We do not need a full XML reader for this: we only look for a few fixed
// markers in the text the server sends.
//
// The domain matters: servers usually refuse a stream for a domain they do
// not host. It is taken from --sni, or from the host name being scanned.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
)

// negotiateXMPP opens the stream, checks STARTTLS is offered and asks for it.
// With serverToServer we speak as another server rather than a client.
func negotiateXMPP(conn net.Conn, reader *bufio.Reader, domain string, serverToServer bool) error {
	if domain == "" {
		return errors.New("XMPP needs a domain name: scan by host name, or give one with --sni DOMAIN")
	}
	if strings.ContainsAny(domain, "'<>&\"") {
		return fmt.Errorf("%q is not a valid domain name", domain)
	}

	// Open the stream.
	namespace, from := "jabber:client", ""
	if serverToServer {
		// A server opening a stream says who it is. The name is not a real
		// one, so nothing can mistake us for the domain's own server.
		namespace, from = "jabber:server", " from='clavesight.invalid'"
	}
	opening := "<?xml version='1.0'?>" +
		"<stream:stream to='" + domain + "'" + from + " xmlns='" + namespace + "' " +
		"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
	if _, err := conn.Write([]byte(opening)); err != nil {
		return err
	}

	// Read until the end of the server's feature list. It ends with
	// "</stream:features>", or is empty: "<stream:features/>".
	features, err := readUntil(reader, "</stream:features>", "<stream:features/>", "</stream:stream>")
	if err != nil {
		return fmt.Errorf("reading features: %w", err)
	}
	if strings.Contains(features, "<stream:error") {
		return fmt.Errorf("server refused the stream for domain %q", domain)
	}
	if !strings.Contains(features, "<starttls") {
		return errors.New("server does not offer STARTTLS")
	}

	// Ask for STARTTLS.
	if _, err := conn.Write([]byte("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
		return err
	}
	answer, err := readUntil(reader, "<proceed", "<failure")
	if err != nil {
		return fmt.Errorf("reading STARTTLS answer: %w", err)
	}
	if strings.Contains(answer, "<failure") {
		return errors.New("server refused STARTTLS")
	}

	// Read to the end of the <proceed .../> element, so nothing of it is
	// left over when TLS starts.
	if !strings.HasSuffix(strings.TrimSpace(answer), ">") {
		if _, err := readUntil(reader, ">"); err != nil {
			return err
		}
	}
	return nil
}

// readUntil reads from the server until the text received contains one of
// the markers, and returns everything read. It reads one byte at a time so
// that it never reads past the marker.
func readUntil(reader *bufio.Reader, markers ...string) (string, error) {
	var text strings.Builder
	for text.Len() < 65536 {
		b, err := reader.ReadByte()
		if err != nil {
			return text.String(), err
		}
		text.WriteByte(b)

		for _, marker := range markers {
			if strings.HasSuffix(text.String(), marker) {
				return text.String(), nil
			}
		}
	}
	return text.String(), errTooLong
}
