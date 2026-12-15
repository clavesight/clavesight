package sysconfig

import (
	"slices"
	"testing"
)

func TestReadWinHTTP(t *testing.T) {
	// 64-bit programs: TLS 1.0 to 1.2 (0x80 + 0x200 + 0x800); 32-bit ones:
	// not set; and a value of 0 means Windows chooses.
	r := fakeRegistry{integers: map[string]uint64{
		winHTTPKey + `|DefaultSecureProtocols`:   0xA80,
		winHTTPKey32 + `|DefaultSecureProtocols`: 0,
	}}
	settings := ReadWinHTTP(r, true)
	if len(settings) != 1 || settings[0].Programs != "64-bit" || settings[0].AllowsTLS13() ||
		!slices.Equal(settings[0].Versions(), []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}) {
		t.Errorf("%+v", settings)
	}
	// With TLS 1.3 listed it does not hold ML-KEM back.
	r = fakeRegistry{integers: map[string]uint64{winHTTPKey + `|DefaultSecureProtocols`: 0x2800}}
	if s := ReadWinHTTP(r, false); len(s) != 1 || !s[0].AllowsTLS13() || s[0].Programs != "32-bit" {
		t.Errorf("32-bit Windows: %+v", s)
	}
	if len(ReadWinHTTP(fakeRegistry{}, true)) != 0 {
		t.Error("nothing set should give nothing")
	}
}
