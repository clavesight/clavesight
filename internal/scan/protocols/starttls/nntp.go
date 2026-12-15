package starttls

// NNTP (Usenet news), RFC 4642: the server greets with "200" (posting
// allowed) or "201" (no posting), we send "STARTTLS" and it answers "382"
// to say TLS may begin. "502" or "580" mean it cannot or will not.

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

func negotiateNNTP(conn net.Conn, reader *bufio.Reader) error {
	greeting, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "200") && !strings.HasPrefix(greeting, "201") {
		return fmt.Errorf("unexpected greeting %q", greeting)
	}

	if err := sendLine(conn, "STARTTLS"); err != nil {
		return err
	}
	answer, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	if !strings.HasPrefix(answer, "382") {
		return fmt.Errorf("server refused STARTTLS: %q", answer)
	}
	return nil
}
