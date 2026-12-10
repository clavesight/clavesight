package starttls

// IRC with the STARTTLS command that InspIRCd and UnrealIRCd offer (the
// IRCv3 "tls" extension, now withdrawn; most servers instead use TLS from
// the first byte on a separate port, which is scanned as ordinary TLS).
//
// Before the client has logged in we send "STARTTLS". The server answers
// with numeric 670 ("go ahead with the TLS handshake") or 691 (it cannot).
// A server that does not know the command says 421, and some servers say
// nothing at all until the client has given a nick name, which ends in the
// timeout with a clear message. Servers also send "NOTICE" lines about
// looking up our host name, and some a PING that has to be answered.
//
//	server: :irc.example.com NOTICE * :*** Looking up your hostname...
//	client: STARTTLS
//	server: :irc.example.com 670 * :STARTTLS successful, go ahead with TLS handshake

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

func negotiateIRC(conn net.Conn, reader *bufio.Reader) error {
	if err := sendLine(conn, "STARTTLS"); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		line, err := readLine(reader)
		if err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
		fields := strings.Fields(line)
		// A line may start with the server's name (":irc.example.com").
		if len(fields) > 0 && strings.HasPrefix(fields[0], ":") {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "PING":
			if err := sendLine(conn, "PONG "+strings.Join(fields[1:], " ")); err != nil {
				return err
			}
		case "670":
			return nil
		case "691", "421", "451", "ERROR":
			return fmt.Errorf("server refused STARTTLS: %q", line)
		}
	}
	return errTooLong
}
