package serviceconf

import (
	"slices"
	"strings"
	"testing"
)

func TestJoinBackslashed(t *testing.T) {
	lines := strings.Split("SSLProtocol all \\\r\n  -SSLv3 \\\n  -TLSv1\nListen 443\nlast \\", "\n")
	joinBackslashed(lines)
	want := []string{"SSLProtocol all  -SSLv3 -TLSv1", "", "", "Listen 443", "last "}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}

func TestJoinStatements(t *testing.T) {
	lines := strings.Split(`server
{
    ssl_protocols # the versions
        TLSv1.2
        TLSv1.3; # both
    content_by_lua_block {
        local x = 1
    }
}`, "\n")
	joinStatements(lines)
	want := []string{"server {", "", "ssl_protocols TLSv1.2 TLSv1.3;", "", "", "content_by_lua_block {", "local x = 1", "}", "}"}
	if !slices.Equal(lines, want) {
		t.Errorf("got %q, want %q", lines, want)
	}
}
