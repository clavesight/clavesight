package libfiles

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// erlangApp is the start of a real description, as ssl 11.8.1 has it.
const erlangApp = "%% Copyright Ericsson AB 1996-2026.\n{application, %s,\n   [{description, \"Erlang/OTP\"},\n    {vsn, \"%s\"},\n    {modules, [ssl_app]}]}.\n"

// writeErlang makes an Erlang with a TLS or SSH library and any number of
// crypto libraries, and gives the path of the description.
func writeErlang(t testing.TB, app, version string, cryptos ...string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "erlang")
	write := func(path, text string) string {
		full := filepath.Join(root, "lib", filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}
	for i, text := range cryptos {
		write(fmt.Sprintf("crypto-5.%d/priv/lib/crypto.so", i), text)
	}
	return write(app+"-"+version+"/ebin/"+app+".app", fmt.Sprintf(erlangApp, app, version))
}

func TestErlang(t *testing.T) {
	const with, without = "\x7fELF\x00atom_mlkem768\x00", "\x7fELF\x00x25519\x00"
	for name, c := range map[string]struct {
		app, version string
		cryptos      []string
		want         string // name, version, looked for, found
	}{
		"TLS":               {"ssl", "11.8.1", []string{with}, "Erlang TLS 11.8.1 [ML-KEM] [ML-KEM]"},
		"an older OpenSSL":  {"ssl", "11.8.1", []string{without}, "Erlang TLS 11.8.1 [ML-KEM] []"},
		"no crypto there":   {"ssl", "11.8.1", nil, "Erlang TLS 11.8.1 [] []"},
		"two that agree":    {"ssl", "11.8.1", []string{with, with}, "Erlang TLS 11.8.1 [ML-KEM] [ML-KEM]"},
		"two that do not":   {"ssl", "11.8.1", []string{with, without}, "Erlang TLS 11.8.1 [] []"},
		"SSH":               {"ssh", "6.1.1", []string{with}, "Erlang SSH 6.1.1 [ML-KEM] [ML-KEM]"},
		"a long, patch one": {"ssl", "11.2.12.16", []string{without}, "Erlang TLS 11.2.12.16 [ML-KEM] []"},
	} {
		path := writeErlang(t, c.app, c.version, c.cryptos...)
		if !IsErlangApp(path) {
			t.Errorf("%s: %s is not looked at", name, path)
		}
		found, ok, err := IdentifyErlang(path)
		if got := fmt.Sprintf("%s %s %v %v", found.Name, found.Version, found.LookedFor, found.FoundInFile); !ok || err != nil || got != c.want {
			t.Errorf("%s: %s (%v, %v), want %s", name, got, ok, err, c.want)
		}
	}
}

// TestNotErlang: files that share the name.
func TestNotErlang(t *testing.T) {
	for _, path := range []string{"/usr/lib/erlang/lib/ssl-11/src/ssl.app", "/usr/lib/erlang/lib/inets-9/ebin/inets.app", "/opt/ssl.app"} {
		if IsErlangApp(filepath.FromSlash(path)) {
			t.Errorf("%s is looked at", path)
		}
	}
	path := filepath.Join(t.TempDir(), "ssl.app")
	for _, text := range []string{"", "{application, sslx, [{vsn, \"1.0\"}]}.", "{application, ssl, [{vsn, \"%VSN%\"}]}."} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if found, ok, err := IdentifyErlang(path); ok || err != nil {
			t.Errorf("%q: %+v, %v", text, found, err)
		}
	}
}

func TestErlangFolder(t *testing.T) {
	for app, want := range map[string]string{
		"/usr/lib/erlang/lib/ssl-11.8.1/ebin/ssl.app":             `/usr/lib/erlang`,
		`C:\Program Files\Erlang OTP\lib\ssl-11.8.1\ebin\ssl.app`: `C:\Program Files\Erlang OTP`,
		"/lib/ssl-11.8.1/ebin/ssl.app":                            "",
		"ssl.app":                                                 "",
	} {
		if got := ErlangFolder(app); got != want {
			t.Errorf("%s: %q, want %q", app, got, want)
		}
	}
}

// FuzzErlangApp: anyone who can write a file can write a description.
func FuzzErlangApp(f *testing.F) {
	f.Add(fmt.Sprintf(erlangApp, "ssl", "11.8.1"))
	f.Add("{application, ssl, [{vsn, \"")
	path := filepath.Join(f.TempDir(), "ssl.app")
	f.Fuzz(func(t *testing.T, text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if found, ok, _ := IdentifyErlang(path); ok && found.Version == "" {
			t.Error("found, with no version")
		}
	})
}
