package starttls

import (
	"bufio"
	"errors"
	"testing"
)

// endless is a server that sends letters for ever and never ends a line. It
// counts what was taken from it.
type endless struct{ taken int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	e.taken += len(p)
	if e.taken > 1<<20 {
		return 0, errors.New("the reader did not stop")
	}
	return len(p), nil
}

// TestLineWithoutEndIsGivenUp checks that such a server cannot make the
// scanner gather its bytes without limit.
func TestLineWithoutEndIsGivenUp(t *testing.T) {
	server := &endless{}
	_, err := readLine(bufio.NewReader(server))
	if !errors.Is(err, errTooLong) || server.taken > 4096 {
		t.Errorf("got error %v after %d bytes, want errTooLong within 4096", err, server.taken)
	}
}
