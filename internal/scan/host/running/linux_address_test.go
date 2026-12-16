//go:build linux

package running

import "testing"

func TestProcAddress(t *testing.T) {
	for text, want := range map[string]string{
		"0100007F":                         "127.0.0.1",
		"00000000":                         "0.0.0.0",
		"00000000000000000000000001000000": "::1",
		"B80D0120000000000000000001000000": "2001:db8::1",
	} {
		if got := procAddress(text).String(); got != want {
			t.Errorf("%s: got %s, want %s", text, got, want)
		}
	}
	if procAddress("12") != nil || procAddress("zz") != nil {
		t.Error("not an address, but one was read")
	}
}

// FuzzProcAddress reads an address of any shape.
func FuzzProcAddress(f *testing.F) {
	f.Add("0100007F")
	f.Add("00000000000000000000000001000000")
	f.Fuzz(func(t *testing.T, text string) {
		noteAddress(map[int]string{1: text}, 1, procAddress(text))
	})
}
