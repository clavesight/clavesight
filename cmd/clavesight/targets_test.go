package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/scanner"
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
		"a.example 22 protocol=shh":   "line 1: unknown protocol",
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
	targets, err := readTargetsFrom(strings.NewReader("\uFEFF\n\nwww.example.com 443\n"), "list.txt")
	if err != nil || len(targets) != 1 || targets[0].Host != "www.example.com" || targets[0].Line != 3 {
		t.Errorf("got %+v, %v", targets, err)
	}
	_, err = readTargetsFrom(strings.NewReader("\n\nexample.com\n"), "list.txt")
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error %v, want one about line 3", err)
	}
}

// writeKeyFile writes an "OpenVPN Static key V1" file whose bytes are all
// the given value, and returns its path.
func writeKeyFile(t *testing.T, dir, name string, value byte) string {
	t.Helper()
	body := strings.Repeat(fmt.Sprintf("%02x", value), 16) // 16 bytes a line
	text := "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat(body+"\n", 16) + "-----END OpenVPN Static key V1-----\n"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseOpenVPNKeySetting(t *testing.T) {
	list := `# keys
vpn1.example.com 1194 openvpn-key=/etc/keys/one.key   # a comment
vpn2.example.com 1194 openvpn-key="C:\Program Files\OpenVPN\ta.key" site=london
vpn3.example.com 1194 protocol=openvpn openvpn-key="/keys/with # hash.key"
www.example.com 443
`
	targets, err := parseTargets(strings.NewReader(list), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/keys/one.key", `C:\Program Files\OpenVPN\ta.key`, "/keys/with # hash.key", ""}
	if len(targets) != 4 {
		t.Fatalf("%d targets, want 4", len(targets))
	}
	for i, target := range targets {
		if target.OpenVPNKeyFile != want[i] {
			t.Errorf("line %d: key file %q, want %q", target.Line, target.OpenVPNKeyFile, want[i])
		}
	}
	if targets[1].Site != "london" || targets[2].Protocol != "openvpn" {
		t.Errorf("the other settings were lost: %+v %+v", targets[1], targets[2])
	}
}

func TestParseOpenVPNKeyMistakes(t *testing.T) {
	tests := map[string]string{
		"vpn.example.com 1194 openvpn-key=":                      "needs the path of a key file",
		`vpn.example.com 1194 openvpn-key="/keys/unfinished.key`: "a double quote is not closed",
		"vpn.example.com 1194 protocol=tls openvpn-key=/k":       "openvpn-key= is for OpenVPN servers, but protocol=tls is set",
		"vpn.example.com 1194 openvpn-keyfile=/k":                "unknown setting \"openvpn-keyfile\" (use protocol=, sni=, site=, openvpn-key=, timeout=, redirect-check= or quic-check=)",
	}
	for file, want := range tests {
		_, err := parseTargets(strings.NewReader(file), "list.txt")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one containing %q", file, err, want)
		}
	}
}

// TestLoadTargetKeys: each key file is read once however many lines use it,
// each line gets its own key, and a wrong path is reported with its line.
func TestLoadTargetKeys(t *testing.T) {
	dir := t.TempDir()
	one, two := writeKeyFile(t, dir, "one.key", 0x11), writeKeyFile(t, dir, "two.key", 0x22)
	list := "a.example.com 1194 openvpn-key=" + one + "\nb.example.com 1194 openvpn-key=" + two +
		"\nc.example.com 1194 openvpn-key=" + one + "\nd.example.com 443\n"
	targets, err := parseTargets(strings.NewReader(list), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := loadTargetKeys(targets, "list.txt"); err != nil {
		t.Fatal(err)
	}
	if targets[0].OpenVPNKey == nil || targets[1].OpenVPNKey == nil || targets[3].OpenVPNKey != nil {
		t.Fatalf("keys: %v %v %v", targets[0].OpenVPNKey, targets[1].OpenVPNKey, targets[3].OpenVPNKey)
	}
	if targets[0].OpenVPNKey != targets[2].OpenVPNKey {
		t.Error("the same file was read twice")
	}
	for i := range 2 {
		if want, err := openvpn.LoadKey(targets[i].OpenVPNKeyFile); err != nil || !reflect.DeepEqual(targets[i].OpenVPNKey, want) {
			t.Errorf("line %d got the wrong key", i+1)
		}
	}
	if reflect.DeepEqual(targets[0].OpenVPNKey, targets[1].OpenVPNKey) {
		t.Error("two files gave the same key")
	}

	// A line's own key is used, and the command-line key for the others.
	global := &openvpn.Key{}
	template := scanner.Options{OpenVPNKey: global, Protocol: "auto"}
	if got := targetOptions(template, targets[1]).OpenVPNKey; got != targets[1].OpenVPNKey {
		t.Error("the line's own key was not used")
	}
	if got := targetOptions(template, targets[3]).OpenVPNKey; got != global {
		t.Error("the command-line key was not used for a line without one")
	}
	if options := targetOptions(template, targets[0]); options.Host != "a.example.com" || options.Port != "1194" {
		t.Errorf("host and port: %s %s", options.Host, options.Port)
	}
}

func TestLoadTargetKeysMistakes(t *testing.T) {
	dir := t.TempDir()
	damaged := filepath.Join(dir, "bad.key")
	os.WriteFile(damaged, []byte("-----BEGIN OpenVPN Static key V1-----\nSECRETWORDS\n-----END OpenVPN Static key V1-----\n"), 0o600)
	for list, want := range map[string]string{
		"a.example.com 1194\nb.example.com 1194 openvpn-key=" + filepath.Join(dir, "missing.key") + "\n": "list.txt line 2: openvpn-key=",
		"a.example.com 1194 openvpn-key=" + damaged + "\n":                                               "the key in the file is damaged",
	} {
		targets, err := parseTargets(strings.NewReader(list), "list.txt")
		if err != nil {
			t.Fatal(err)
		}
		err = loadTargetKeys(targets, "list.txt")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got error %v, want one containing %q", err, want)
		}
		if err != nil && strings.Contains(err.Error(), "SECRETWORDS") {
			t.Error("the error shows the contents of a key file")
		}
	}
}

// timeout= and redirect-check= on a line override the command-line options
// for that target only.
func TestParseTimeoutAndRedirectCheck(t *testing.T) {
	list := `slow.example.com 443 timeout=30s
vpn.example.com 7443 redirect-check=on site=london timeout=1m30s
www.example.com 443
`
	targets, err := parseTargets(strings.NewReader(list), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	template := scanner.Options{Timeout: 5 * time.Second, RedirectCheck: scanner.RedirectAuto}
	wantTimeout := []time.Duration{30 * time.Second, 90 * time.Second, 5 * time.Second}
	wantCheck := []string{scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectAuto}
	for i, target := range targets {
		options := targetOptions(template, target)
		if options.Timeout != wantTimeout[i] || options.RedirectCheck != wantCheck[i] {
			t.Errorf("line %d: timeout %v, redirect-check %q; want %v, %q",
				target.Line, options.Timeout, options.RedirectCheck, wantTimeout[i], wantCheck[i])
		}
	}
	if targets[1].Site != "london" {
		t.Errorf("the site setting was lost: %+v", targets[1])
	}
}

func TestParseTimeoutAndRedirectCheckMistakes(t *testing.T) {
	for _, line := range []string{
		"a.example.com 443 timeout=",
		"a.example.com 443 timeout=soon",
		"a.example.com 443 timeout=30",
		"a.example.com 443 timeout=0s",
		"a.example.com 443 timeout=-5s",
		"a.example.com 443 redirect-check=",
		"a.example.com 443 redirect-check=yes",
	} {
		_, err := parseTargets(strings.NewReader(line+"\n"), "list.txt")
		if err == nil || !strings.Contains(err.Error(), "list.txt line 1") {
			t.Errorf("%q: error %v, want one naming list.txt line 1", line, err)
		}
	}
}

// quic-check= on a line overrides --quic-check for that target only, and
// takes only on or off.
func TestParseQUICCheck(t *testing.T) {
	list := "www.example.com 443 quic-check=off\nshop.example.com 443\n"
	targets, err := parseTargets(strings.NewReader(list), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	template := scanner.Options{QUICCheck: scanner.QUICCheckOn}
	if got := targetOptions(template, targets[0]).QUICCheck; got != scanner.QUICCheckOff {
		t.Errorf("line 1: quic-check %q, want off", got)
	}
	if got := targetOptions(template, targets[1]).QUICCheck; got != scanner.QUICCheckOn {
		t.Errorf("line 2: quic-check %q, want on", got)
	}
	if _, err := parseTargets(strings.NewReader("www.example.com 443 quic-check=auto\n"), "list.txt"); err == nil || !strings.Contains(err.Error(), "quic-check= must be on or off") {
		t.Errorf("quic-check=auto: got %v", err)
	}
}

// TestHostAndPortChecksThePort checks that a port that could never connect
// is refused before anything is scanned or saved.
func TestHostAndPortChecksThePort(t *testing.T) {
	for _, args := range [][]string{{"example.com", "443"}, {"example.com:1"}, {"[::1]:65535"}} {
		if _, _, err := hostAndPort(args); err != nil {
			t.Errorf("%v refused: %v", args, err)
		}
	}
	for _, args := range [][]string{{"example.com", "99999"}, {"example.com", "0"}, {"example.com:-1"}, {"example.com", "https"}, {"example.com:"}, {":443"}} {
		if _, _, err := hostAndPort(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
