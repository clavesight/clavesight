package textfile

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"
	"unicode/utf8"
)

// encode writes text as Windows would, with its byte order mark.
func encode(order binary.AppendByteOrder, text string) []byte {
	out := order.AppendUint16(nil, 0xFEFF)
	for _, unit := range utf16.Encode([]rune(text)) {
		out = order.AppendUint16(out, unit)
	}
	return out
}

func TestReader(t *testing.T) {
	long := strings.Repeat("{\"name\": \"caf\u00e9 \u2713 \U0001F512\"}\r\n", 5000)
	for name, c := range map[string]struct {
		file []byte
		want string
	}{
		"plain":                   {[]byte("plain \u2713"), "plain \u2713"},
		"UTF-8 with a mark":       {[]byte("\ufeff{}"), "{}"},
		"UTF-16 LE":               {encode(binary.LittleEndian, "{\"a\": \"\U0001F512\"}\r\n"), "{\"a\": \"\U0001F512\"}\r\n"},
		"UTF-16 BE":               {encode(binary.BigEndian, "caf\u00e9"), "caf\u00e9"},
		"long":                    {encode(binary.LittleEndian, long), long},
		"only a mark":             {encode(binary.LittleEndian, ""), ""},
		"empty":                   {nil, ""},
		"one byte":                {[]byte{0xFF}, "\xff"},
		"an odd last byte":        {append(encode(binary.LittleEndian, "ab"), 'c'), "ab\ufffd"},
		"half a pair at the end":  {[]byte{0xFF, 0xFE, 0x3D, 0xD8}, "\ufffd"},
		"half a pair, then text":  {[]byte{0xFF, 0xFE, 0x3D, 0xD8, 'a', 0}, "\ufffda"},
		"the second half of none": {[]byte{0xFF, 0xFE, 0x12, 0xDD, 'a', 0}, "\ufffda"},
	} {
		got, err := io.ReadAll(Reader(bytes.NewReader(c.file)))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: got %.60q (%v), want %.60q", name, got, err, c.want)
		}
	}
	// It must also behave as a reader should, however little is asked for.
	if err := iotest.TestReader(Reader(bytes.NewReader(encode(binary.LittleEndian, long))), []byte(long)); err != nil {
		t.Error(err)
	}
}

func TestFiles(t *testing.T) {
	folder := t.TempDir()
	for name, c := range map[string]struct {
		file  []byte
		utf16 bool
		text  string
	}{
		"utf16": {encode(binary.LittleEndian, "text"), true, "text"},
		"mark":  {[]byte("\ufefftext"), false, "text"},
		"big":   {encode(binary.BigEndian, "text"), true, "text"},
		"plain": {[]byte("text"), false, "text"},
		"empty": {nil, false, ""},
		"short": {[]byte("t"), false, "t"},
	} {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, c.file, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := IsUTF16(path); err != nil || got != c.utf16 {
			t.Errorf("%s: UTF-16 %v (%v), want %v", name, got, err, c.utf16)
		}
		if got, err := ReadFile(path); err != nil || string(got) != c.text {
			t.Errorf("%s: %q (%v), want %q", name, got, err, c.text)
		}
	}
	missing := filepath.Join(folder, "missing")
	if _, err := ReadFile(missing); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := IsUTF16(missing); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := IsUTF16(folder); err == nil {
		t.Error("a folder was looked into as text")
	}
}

// FuzzReader: any bytes at all are read to the end, and UTF-16 becomes valid
// UTF-8.
func FuzzReader(f *testing.F) {
	f.Add([]byte("plain"))
	f.Add(encode(binary.LittleEndian, "a \U0001F512"))
	f.Add([]byte{0xFE, 0xFF, 0xD8, 0x3D, 0x00})
	f.Fuzz(func(t *testing.T, file []byte) {
		got, err := io.ReadAll(Reader(bytes.NewReader(file)))
		if err != nil {
			t.Fatal(err)
		}
		if (bytes.HasPrefix(file, markUTF16LE) || bytes.HasPrefix(file, markUTF16BE)) && !utf8.Valid(got) {
			t.Errorf("%q gave %q", file, got)
		}
	})
}
