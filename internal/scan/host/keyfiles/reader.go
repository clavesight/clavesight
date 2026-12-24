package keyfiles

// The two ways bytes come out of a key file: one at a time straight from
// the file (a DER file, or the text lines of a PEM file), or decoded from
// PEM's base64 text, four characters (three bytes) at a time. Neither
// reads ahead: nothing past the last byte asked for (or, for base64, past
// the end of its group of three) is read from the file.

import (
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

// source gives a key's bytes one at a time.
type source interface {
	next() (byte, error)
}

// errEndOfBlock means the base64 text of a PEM block ended (its END line
// began).
var errEndOfBlock = errors.New("end of the PEM block")

// fileBytes reads a file one byte at a time. Each byte is a separate read,
// so the program never holds a byte it did not ask for.
type fileBytes struct {
	file io.Reader
	back []byte // bytes put back by unread, given out again first

	pastCertificates bool // see read
}

// next gives the file's next byte.
func (f *fileBytes) next() (byte, error) {
	if len(f.back) > 0 {
		b := f.back[0]
		f.back = f.back[1:]
		return b, nil
	}
	var one [1]byte
	if _, err := io.ReadFull(f.file, one[:]); err != nil {
		return 0, err
	}
	return one[0], nil
}

// unread puts a byte back, to be given out again by next.
func (f *fileBytes) unread(b byte) {
	f.back = append([]byte{b}, f.back...)
}

// maxLine is the longest text line read; a longer one means the file is
// not a key file.
const maxLine = 4096

// line reads the rest of a text line, without its line end. At the end of
// the file it gives what there was, or io.EOF if there was nothing. A
// control character (other than a tab) means the file is not text.
func (f *fileBytes) line() (string, error) {
	var text strings.Builder
	for {
		b, err := f.next()
		if err == io.EOF && text.Len() > 0 {
			return text.String(), nil
		}
		if err != nil {
			return "", err
		}
		switch {
		case b == '\n':
			return strings.TrimSuffix(text.String(), "\r"), nil
		case b < ' ' && b != '\t' && b != '\r':
			return "", ErrNotKey
		}
		if text.Len() >= maxLine {
			return "", ErrNotKey
		}
		text.WriteByte(b)
	}
}

// pemBytes decodes the base64 text of a PEM block, one group of four
// characters (three bytes) at a time, as the bytes are asked for.
type pemBytes struct {
	text    *fileBytes
	carry   []byte // base64 characters already read, decoded first
	decoded []byte // decoded bytes not given out yet
}

// next gives the block's next decoded byte, or errEndOfBlock after the
// last one.
func (p *pemBytes) next() (byte, error) {
	if len(p.decoded) == 0 {
		if err := p.group(); err != nil {
			return 0, err
		}
	}
	b := p.decoded[0]
	p.decoded = p.decoded[1:]
	return b, nil
}

// group reads and decodes the next four base64 characters, passing over
// line ends. A "-" (the start of the END line) ends the block.
func (p *pemBytes) group() error {
	take := min(4, len(p.carry))
	chars := append([]byte{}, p.carry[:take]...)
	p.carry = p.carry[take:]
	for len(chars) < 4 {
		c, err := p.text.next()
		if err != nil {
			return err
		}
		switch {
		case c == '\n' || c == '\r' || c == ' ' || c == '\t':
			continue
		case c == '-' && len(chars) == 0:
			return errEndOfBlock
		case isBase64(c):
			chars = append(chars, c)
		default:
			return ErrNotKey
		}
	}
	out := make([]byte, 3)
	n, err := base64.StdEncoding.Decode(out, chars)
	if err != nil || n == 0 {
		return ErrNotKey
	}
	p.decoded = out[:n]
	return nil
}

// isBase64 says whether c is one of base64's characters (padding "="
// included).
func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// readN reads n bytes from a source.
func readN(s source, n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		b, err := s.next()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// skip reads past n bytes (public ones: the rest of an RSA modulus, say).
func skip(s source, n int) error {
	for ; n > 0; n-- {
		if _, err := s.next(); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// DER: each item is a tag byte, a length, then that many bytes
// ---------------------------------------------------------------------------

// The DER tags used here.
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagNull        = 0x05
	tagOID         = 0x06
	tagSequence    = 0x30
)

// readLength reads a DER length: one byte under 128, or 0x81 to 0x83 and
// then the length in one to three bytes (keys are well under 16 MB).
func readLength(s source) (int, error) {
	first, err := s.next()
	if err != nil {
		return 0, err
	}
	if first < 0x80 {
		return int(first), nil
	}
	count := int(first & 0x7f)
	if count == 0 || count > 3 {
		return 0, ErrNotKey
	}
	length := 0
	for i := 0; i < count; i++ {
		b, err := s.next()
		if err != nil {
			return 0, err
		}
		length = length<<8 | int(b)
	}
	return length, nil
}

// expect reads an item's tag, which must be tag, and its length.
func expect(s source, tag byte) (int, error) {
	got, err := s.next()
	if err != nil {
		return 0, err
	}
	if got != tag {
		return 0, ErrNotKey
	}
	return readLength(s)
}

// integerBits reads the start of a DER INTEGER of length bytes (its tag
// and length already read) and gives its size in bits. Only the leading
// zero bytes and the first other byte are read.
func integerBits(s source, length int) (bits, read int, err error) {
	for read < length {
		b, err := s.next()
		if err != nil {
			return 0, read, err
		}
		read++
		if b != 0 {
			bits = (length-read+1)*8 - leadingZeros(b)
			return bits, read, nil
		}
	}
	return 0, read, nil
}

// leadingZeros counts the zero bits at the top of a byte.
func leadingZeros(b byte) int {
	count := 0
	for mask := byte(0x80); mask != 0 && b&mask == 0; mask >>= 1 {
		count++
	}
	return count
}
