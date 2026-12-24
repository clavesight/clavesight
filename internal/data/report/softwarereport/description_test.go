package softwarereport

import "testing"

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
