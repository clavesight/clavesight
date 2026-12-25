package starttls

// The server's part (see server.go) of NNTP, ManageSieve and IRC. Their
// clients' part is in nntp.go, sieve.go and irc.go, which show what is said.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// NNTP (RFC 3977, STARTTLS in RFC 4642)
// ---------------------------------------------------------------------------

// acceptNNTP greets the client and answers STARTTLS with "382".
func acceptNNTP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	if err := say(conn, a, "200 "+serverName+" ready"); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		switch strings.ToUpper(firstWord(line)) {
		case "CAPABILITIES":
			// A list of capabilities, ended by a line holding a dot.
			err = say(conn, a, "101 Capability list:", "VERSION 2", "READER", "STARTTLS", ".")
		case "MODE": // MODE READER: the client reads news, rather than passing it on
			err = say(conn, a, "200 "+serverName+" ready")
		case "STARTTLS":
			return say(conn, a, "382 Continue with TLS negotiation")
		case "QUIT":
			_ = say(conn, a, "205 Bye")
			return errClientQuit
		default:
			err = say(conn, a, "483 Use STARTTLS first")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// ManageSieve (RFC 5804)
// ---------------------------------------------------------------------------

// acceptSieve greets the client with its capabilities, of which the empty
// "SASL" says that no login is possible yet, and answers STARTTLS with "OK".
func acceptSieve(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	capabilities := func(end string) error {
		return say(conn, a, `"IMPLEMENTATION" "`+serverName+`"`, `"SASL" ""`, `"SIEVE" "fileinto"`, `"STARTTLS"`, `"VERSION" "1.0"`, end)
	}
	if err := capabilities(`OK "` + serverName + ` ready"`); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		if err := skipLiterals(reader, line); err != nil {
			return err
		}
		switch strings.ToUpper(firstWord(line)) {
		case "CAPABILITY":
			err = capabilities(`OK "Capability completed"`)
		case "STARTTLS":
			return say(conn, a, `OK "Begin TLS negotiation now"`)
		case "NOOP":
			err = say(conn, a, `OK "NOOP completed"`)
		case "LOGOUT":
			_ = say(conn, a, `OK "Logout completed"`)
			return errClientQuit
		default:
			err = say(conn, a, `NO "Use STARTTLS first"`)
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// maxLiteral is the longest literal skipLiterals reads past.
const maxLiteral = 65536

// skipLiterals reads past the rest of a ManageSieve command whose line ends
// with a "literal": "{34+}" says that 34 bytes of text follow, and then the
// rest of the command, which may end with another. A client sends them without
// waiting for an answer, and they may be its password, so they are not
// recorded.
func skipLiterals(reader *bufio.Reader, line string) error {
	for strings.HasSuffix(line, "}") {
		length, err := strconv.ParseUint(strings.TrimSuffix(line[strings.LastIndex(line, "{")+1:len(line)-1], "+"), 10, 32)
		if err != nil {
			return nil // only text that ends with "}"
		}
		if length > maxLiteral {
			return errTooLong
		}
		if _, err := io.CopyN(io.Discard, reader, int64(length)); err != nil {
			return fmt.Errorf("reading the rest of the client's command: %w", err)
		}
		if line, err = readLine(reader); err != nil {
			return fmt.Errorf("reading the rest of the client's command: %w", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// IRC (STARTTLS and the "tls" capability, from IRCv3)
// ---------------------------------------------------------------------------

// acceptIRC waits for the client, which speaks first, and answers STARTTLS
// with "670". Some clients ask for it at once, others only if the server lists
// "tls" among its capabilities (CAP LS).
//
// NICK, USER and PASS log the client in, and a server says nothing to them
// until it has all it needs. A client that is still asking about capabilities
// may send them first and STARTTLS afterwards. Otherwise USER is the last thing
// it sends, so it is not going to ask for TLS.
func acceptIRC(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	const from = ":" + serverName + " "
	asking := false // about capabilities, until CAP END
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		words := append(strings.Fields(strings.ToUpper(line)), "", "") // so that there are two at least
		switch {
		case words[0] == "STARTTLS":
			return say(conn, a, from+"670 * :STARTTLS successful, go ahead with TLS handshake")
		case words[0] == "CAP" && (words[1] == "LS" || words[1] == "LIST"):
			asking = true
			err = say(conn, a, from+"CAP * "+words[1]+" :tls")
		case words[0] == "CAP" && words[1] == "REQ":
			asking = true
			_, wanted, _ := strings.Cut(line, ":")
			answer := "NAK"
			if strings.TrimSpace(wanted) == "tls" {
				answer = "ACK"
			}
			err = say(conn, a, from+"CAP * "+answer+" :"+wanted)
		case words[0] == "USER" && !asking, words[0] == "CAP" && words[1] == "END":
			_ = say(conn, a, "ERROR :Use STARTTLS first")
			return errNoTLSRequest
		case words[0] == "NICK", words[0] == "USER", words[0] == "PASS":
			// Nothing is said to these.
		case words[0] == "PING":
			_, token, _ := strings.Cut(line, " ")
			err = say(conn, a, from+"PONG "+serverName+" "+token)
		case words[0] == "QUIT":
			_ = say(conn, a, "ERROR :Bye")
			return errClientQuit
		default:
			err = say(conn, a, from+"451 * :Use STARTTLS first")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}
