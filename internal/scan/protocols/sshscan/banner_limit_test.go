package sshscan

import (
	"bufio"
	"strings"
	"testing"
)

// A banner line is read, other lines before it are skipped, and lines that
// are too long are refused instead of being held in memory.
func TestReadBannerLimits(t *testing.T) {
	tests := []struct {
		name, input, want string
		fails             bool
	}{
		{"plain", "SSH-2.0-OpenSSH_10.0\r\n", "SSH-2.0-OpenSSH_10.0", false},
		{"text first", "Welcome\r\nSSH-2.0-x\r\n", "SSH-2.0-x", false},
		{"longest allowed", "SSH-2.0-" + strings.Repeat("a", 245) + "\r\n", "", false}, // 255 with the line ending
		{"banner too long", "SSH-2.0-" + strings.Repeat("a", 300) + "\r\n", "", true},
		{"junk line far too long", strings.Repeat("x", 100000) + "\r\nSSH-2.0-x\r\n", "", true},
	}
	for _, test := range tests {
		got, err := readBanner(bufio.NewReader(strings.NewReader(test.input)))
		if (err != nil) != test.fails {
			t.Errorf("%s: error %v", test.name, err)
		}
		if test.want != "" && got != test.want {
			t.Errorf("%s: got %q", test.name, got)
		}
	}
}
