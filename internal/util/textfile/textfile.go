// Package textfile reads the text files that the user hands to Clavesight (a
// policy, a list of targets, results, nmap's output), whichever way Windows
// wrote them.
//
// Windows PowerShell 5.1, the one that comes with Windows, writes
// "clavesight policy write > my-policy.json" as UTF-16, not the UTF-8 that
// Clavesight printed, and its "Out-File -Encoding utf8" puts a byte order mark
// in front. Both files look right in any editor. Reader gives plain UTF-8
// for either.
package textfile

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"
)

// The byte order marks: the invisible character U+FEFF that starts a file,
// as each encoding writes it. A UTF-16 file without one is not recognised;
// PowerShell always writes it.
var (
	markUTF8    = []byte{0xEF, 0xBB, 0xBF}
	markUTF16LE = []byte{0xFF, 0xFE} // what Windows writes
	markUTF16BE = []byte{0xFE, 0xFF}
)

// Reader gives the text of r as UTF-8 without a byte order mark. Text that
// has no mark passes through as it is.
func Reader(r io.Reader) io.Reader {
	buffered := bufio.NewReader(r)
	start, _ := buffered.Peek(len(markUTF8)) // less, if there is less
	switch {
	case bytes.HasPrefix(start, markUTF8):
		_, _ = buffered.Discard(len(markUTF8))
	case bytes.HasPrefix(start, markUTF16LE):
		_, _ = buffered.Discard(len(markUTF16LE))
		return &utf16Reader{from: buffered, order: binary.LittleEndian}
	case bytes.HasPrefix(start, markUTF16BE):
		_, _ = buffered.Discard(len(markUTF16BE))
		return &utf16Reader{from: buffered, order: binary.BigEndian}
	}
	return buffered
}

// ReadFile is os.ReadFile through Reader.
func ReadFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(Reader(file))
}

// IsUTF16 says whether the file starts as UTF-16 text does. Adding UTF-8 to
// such a file would make both parts unreadable together.
func IsUTF16(path string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	start := make([]byte, len(markUTF16LE))
	if _, err := io.ReadFull(file, start); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil // too short to be any text
		}
		return false, err
	}
	return bytes.Equal(start, markUTF16LE) || bytes.Equal(start, markUTF16BE), nil
}

// utf16Reader turns UTF-16 into UTF-8 as it is read, so that a large results
// file is never held in memory whole.
type utf16Reader struct {
	from  *bufio.Reader
	order binary.ByteOrder
	ready []byte // UTF-8 not yet handed over
	err   error  // why there is no more to read
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(u.ready) < len(p) && u.err == nil {
		u.next()
	}
	if len(u.ready) == 0 {
		return 0, u.err
	}
	n := copy(p, u.ready)
	u.ready = u.ready[:copy(u.ready, u.ready[n:])]
	return n, nil
}

// next decodes one character. What is not valid UTF-16 (half of a pair, an
// odd last byte) becomes U+FFFD, the character that stands for damage, as
// when Go decodes any other text.
func (u *utf16Reader) next() {
	var two [2]byte
	if _, err := io.ReadFull(u.from, two[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			u.ready = utf8.AppendRune(u.ready, utf8.RuneError)
			err = io.EOF
		}
		u.err = err
		return
	}
	char := rune(u.order.Uint16(two[:]))
	if utf16.IsSurrogate(char) {
		// The first half of a pair: the second is taken only if it is one.
		pair := rune(utf8.RuneError)
		if second, err := u.from.Peek(2); err == nil {
			pair = utf16.DecodeRune(char, rune(u.order.Uint16(second)))
		}
		if pair != utf8.RuneError {
			_, _ = u.from.Discard(2)
		}
		char = pair
	}
	u.ready = utf8.AppendRune(u.ready, char)
}
