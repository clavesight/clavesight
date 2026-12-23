// Package xmltext opens the XML settings files of other programs (Tomcat's
// server.xml, WildFly's standalone.xml, a .NET program's .config), whichever
// encoding they are written in.
//
// Go's own reader knows only UTF-8, and stops at the first line of a file that
// names anything else, such as encoding="ISO-8859-1", though Java and .NET
// read it without trouble.
package xmltext

import (
	"bufio"
	"encoding/xml"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/clavesight/clavesight/internal/util/textfile"
)

// NewDecoder reads XML from r as UTF-8.
//
// UTF-16 is recognised by its byte order mark, as textfile does. Any other
// encoding is read as ISO-8859-1, in which each byte is one letter. That is
// right for the plain letters of nearly every encoding, which is all that the
// names, numbers and switches Clavesight looks for are made of. Letters with
// accents, in a comment for example, may come out wrong.
func NewDecoder(r io.Reader) *xml.Decoder {
	decoder := xml.NewDecoder(textfile.Reader(r))
	decoder.CharsetReader = func(encoding string, input io.Reader) (io.Reader, error) {
		if strings.HasPrefix(strings.ToLower(encoding), "utf-16") {
			return input, nil // textfile has turned it into UTF-8 already
		}
		return &latin1{from: bufio.NewReader(input)}, nil
	}
	return decoder
}

// latin1 turns ISO-8859-1 into UTF-8.
type latin1 struct {
	from  *bufio.Reader
	ready []byte // UTF-8 not yet handed over
}

func (l *latin1) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(l.ready) == 0 {
		b, err := l.from.ReadByte()
		if err != nil {
			return 0, err
		}
		l.ready = utf8.AppendRune(l.ready, rune(b))
	}
	n := copy(p, l.ready)
	l.ready = l.ready[n:]
	return n, nil
}
