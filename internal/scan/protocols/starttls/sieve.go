package starttls

// ManageSieve (RFC 5804), the protocol for uploading mail filters, usually
// on port 4190 beside a mail server.
//
// The server greets with its capabilities, one quoted item per line, ending
// with a line that starts "OK". STARTTLS is among them if it is offered.
// We send "STARTTLS" and the server answers a line starting "OK" ("NO"
// means it refuses), after which TLS begins:
//
//	server: "IMPLEMENTATION" "Dovecot Pigeonhole"
//	server: "SIEVE" "fileinto vacation"
//	server: "STARTTLS"
//	server: OK "Dovecot ready."
//	client: STARTTLS
//	server: OK "Begin TLS negotiation now."

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
)

func negotiateSieve(conn net.Conn, reader *bufio.Reader) error {
	capabilities, err := readSieveResponse(reader)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.Contains(strings.ToUpper(capabilities), "\"STARTTLS\"") {
		return errors.New("server does not offer STARTTLS")
	}

	if err := sendLine(conn, "STARTTLS"); err != nil {
		return err
	}
	if _, err := readSieveResponse(reader); err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	return nil
}

// readSieveResponse reads lines up to the one that ends the response, which
// starts with OK (success), NO (refused) or BYE (the server is leaving). It
// returns all the lines, or an error unless the last was OK.
func readSieveResponse(reader *bufio.Reader) (string, error) {
	lines := []string{}
	for i := 0; i < 100; i++ {
		line, err := readLine(reader)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)

		word := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch word {
		case "OK":
			return strings.Join(lines, "\n"), nil
		case "NO", "BYE":
			return "", fmt.Errorf("server answered %q", line)
		}
	}
	return "", errTooLong
}
