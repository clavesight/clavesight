package main

import (
	"strings"
	"testing"
)

func TestParseTargets(t *testing.T) {
	file := `# servers to scan
www.example.com 443
mail.example.com:587 protocol=smtp   # mail
192.0.2.10 443 sni=www.example.com

[2001:db8::1]:22
2001:db8::2 2222
10.0.0.5 443 site=london
`
	targets, err := parseTargets(strings.NewReader(file), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{
		{Line: 2, Host: "www.example.com", Port: "443"},
		{Line: 3, Host: "mail.example.com", Port: "587", Protocol: "smtp"},
		{Line: 4, Host: "192.0.2.10", Port: "443", ServerName: "www.example.com"},
		{Line: 6, Host: "2001:db8::1", Port: "22"},
		{Line: 7, Host: "2001:db8::2", Port: "2222"},
		{Line: 8, Host: "10.0.0.5", Port: "443", Site: "london"},
	}
	if len(targets) != len(want) {
		t.Fatalf("got %+v", targets)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Errorf("target %d: got %+v, want %+v", i, targets[i], want[i])
		}
	}
	if name := targetName(targets[3]); name != "[2001:db8::1] port 22" {
		t.Errorf("targetName = %q", name)
	}
}

func TestParseTargetsMistakes(t *testing.T) {
	tests := map[string]string{
		"example.com":                 "line 1",
		"example.com 443 colour=blue": "unknown setting",
		"# nothing\n\n":               "no targets",
		"a.example 443\nb.example":    "line 2",
	}
	for file, want := range tests {
		_, err := parseTargets(strings.NewReader(file), "list.txt")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one containing %q", file, err, want)
		}
	}
}

// TestReadTargetsList checks that a plain list is still recognised, with a
// byte order mark, and that line numbers count the blank lines at the top.
func TestReadTargetsList(t *testing.T) {
	targets, err := readTargetsFrom(strings.NewReader(byteOrderMark+"\n\nwww.example.com 443\n"), "list.txt")
	if err != nil || len(targets) != 1 || targets[0].Host != "www.example.com" || targets[0].Line != 3 {
		t.Errorf("got %+v, %v", targets, err)
	}
	_, err = readTargetsFrom(strings.NewReader("\n\nexample.com\n"), "list.txt")
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error %v, want one about line 3", err)
	}
}
