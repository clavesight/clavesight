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
		case "ERROR":
			if ircTurnedAway(line) {
				return ircBlocked(line)
			}
			return fmt.Errorf("server refused STARTTLS: %q", line)
		case "691", "421", "451":
			return fmt.Errorf("server refused STARTTLS: %q", line)
		}
	}
	return errTooLong
}

// ircTurnedAway says whether a server closes the connection because this address has made too
// many: UnrealIRCd's "Too many unknown connections from your IP" and "Throttled: Reconnecting
// too fast". UnrealIRCd 6 allows three that have not logged in, and keeps counting one that
// broke off its TLS handshake for a minute or more, as every one of a scan does.
func ircTurnedAway(line string) bool {
	line = strings.ToLower(line)
	return strings.Contains(line, "too many") || strings.Contains(line, "too fast") || strings.Contains(line, "throttled")
}

// ircBlocked is the error for such a server. It is an ErrHostBlocked.
type ircBlocked string

func (e ircBlocked) Error() string {
	return fmt.Sprintf("the server turned this computer's address away for connecting too often (%q). "+
		"Scan its TLS port instead, which is usually 6697, or ask its administrator to exempt this address", string(e))
}

func (ircBlocked) Is(target error) bool { return target == ErrHostBlocked }
