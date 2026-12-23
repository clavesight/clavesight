package starttls

// SMTP, IMAP, POP3 and FTP: protocols made of plain text lines.
//
// Each sends a greeting, we send one or two commands, and the server says
// yes or no. The commands come from:
//
//	SMTP  RFC 3207  "STARTTLS"
//	IMAP  RFC 3501  "a1 STARTTLS"
//	POP3  RFC 2595  "STLS"
//	FTP   RFC 4217  "AUTH TLS"
//	LMTP  RFC 2033  as SMTP, but greeting with "LHLO" (RFC 3207 for STARTTLS)

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
)

// negotiateSMTP: greeting "220", then EHLO, then STARTTLS answered by "220".
func negotiateSMTP(conn net.Conn, reader *bufio.Reader) error {
	return negotiateSMTPFamily(conn, reader, "EHLO")
}

// negotiateLMTP is SMTP's way of handing mail to a mailbox (Dovecot's
// "lmtp" service, port 24 in some set-ups). It is the same conversation, but
// the client introduces itself with LHLO.
func negotiateLMTP(conn net.Conn, reader *bufio.Reader) error {
	return negotiateSMTPFamily(conn, reader, "LHLO")
}

// negotiateSMTPFamily does the SMTP conversation, introducing us with the
// given command (EHLO for SMTP, LHLO for LMTP).
func negotiateSMTPFamily(conn net.Conn, reader *bufio.Reader, hello string) error {
	if _, err := readNumberedReply(reader, "220"); err != nil {
		return fmt.Errorf("greeting: %w", err)
	}

	// The hello introduces us and asks what the server supports.
	if err := sendLine(conn, hello+" clavesight"); err != nil {
		return err
	}
	features, err := readNumberedReply(reader, "250")
	if err != nil {
		return fmt.Errorf("%s: %w", hello, err)
	}
	if !strings.Contains(strings.ToUpper(features), "STARTTLS") {
		return fmt.Errorf("server does not offer STARTTLS")
	}

	if err := sendLine(conn, "STARTTLS"); err != nil {
		return err
	}
	if _, err := readNumberedReply(reader, "220"); err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	return nil
}

// negotiateFTP: greeting "220", then AUTH TLS answered by "234".
func negotiateFTP(conn net.Conn, reader *bufio.Reader) error {
	if _, err := readNumberedReply(reader, "220"); err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if err := sendLine(conn, "AUTH TLS"); err != nil {
		return err
	}
	if _, err := readNumberedReply(reader, "234"); err != nil {
		return fmt.Errorf("AUTH TLS: %w", err)
	}
	return nil
}

// negotiateIMAP: greeting "* OK", then "a1 STARTTLS" answered by "a1 OK".
//
// IMAP commands start with a tag ("a1") that the server repeats in its
// final answer; lines starting with "*" in between are extra information.
func negotiateIMAP(conn net.Conn, reader *bufio.Reader) error {
	greeting, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "* OK") {
		return fmt.Errorf("unexpected greeting %q", greeting)
	}

	if err := sendLine(conn, "a1 STARTTLS"); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		line, err := readLine(reader)
		if err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
		if strings.HasPrefix(line, "a1 ") {
			if strings.HasPrefix(line, "a1 OK") {
				return nil
			}
			return fmt.Errorf("server refused STARTTLS: %q", line)
		}
	}
	return errTooLong
}

// negotiatePOP3: greeting "+OK", then STLS answered by "+OK".
func negotiatePOP3(conn net.Conn, reader *bufio.Reader) error {
	greeting, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "+OK") {
		return fmt.Errorf("unexpected greeting %q", greeting)
	}

	if err := sendLine(conn, "STLS"); err != nil {
		return err
	}
	answer, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("STLS: %w", err)
	}
	if !strings.HasPrefix(answer, "+OK") {
		return fmt.Errorf("server refused STLS: %q", answer)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Line helpers
// ---------------------------------------------------------------------------

// sendLine sends one line of text, ending it with CR LF as these protocols
// require.
func sendLine(conn net.Conn, line string) error {
	_, err := conn.Write([]byte(line + "\r\n"))
	return err
}

// readLine reads one line and returns it without the line ending.
//
// A line may be no longer than the reader's buffer (4096 bytes for
// bufio.NewReader, which is what every caller uses). ReadSlice gives up when
// the buffer is full, so a server that never sends a line end cannot make us
// hold more than that.
func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errTooLong
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readNumberedReply reads an SMTP or FTP reply and checks its 3-digit code.
//
// A reply can take several lines. The first has a dash after the code
// ("250-") if more follow, and the last has a space ("250 "). In SMTP every
// line between them starts with the code too, but in FTP they may be any text
// (RFC 959 section 4.2): ProFTPD sends its welcome message like that. All the
// lines are returned, joined together.
func readNumberedReply(reader *bufio.Reader, wantCode string) (string, error) {
	lines := []string{}
	for i := 0; i < 100; i++ {
		line, err := readLine(reader)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)

		if strings.HasPrefix(line, "421") {
			// "Service not available, try again later" (SMTP and FTP).
			return "", fmt.Errorf("%w: %q", ErrServerBusy, line)
		}
		if !strings.HasPrefix(line, wantCode) {
			if i > 0 && !startsWithCode(line) {
				continue // the text between an FTP reply's first and last lines
			}
			return "", fmt.Errorf("server replied %q", line)
		}
		if len(line) == 3 || line[3] == ' ' {
			return strings.Join(lines, "\n"), nil // the last line
		}
	}
	return "", errTooLong
}

// startsWithCode says whether a line starts like a reply: three digits, then
// a space, a dash or nothing. (Text in an FTP reply that starts with a number
// has to be indented, so that it cannot be mistaken for one.)
func startsWithCode(line string) bool {
	if len(line) < 3 || strings.Trim(line[:3], "0123456789") != "" {
		return false
	}
	return len(line) == 3 || line[3] == ' ' || line[3] == '-'
}
