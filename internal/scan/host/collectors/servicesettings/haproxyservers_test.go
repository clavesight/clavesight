package servicesettings

import "testing"

// What HAProxy does with each of these was seen with HAProxy 3.4, by looking at what it
// offered to a server.
func TestHAProxyServers(t *testing.T) {
	const program, config = "/usr/sbin/haproxy", "/etc/haproxy/haproxy.cfg"
	const away, bad = " server s 192.0.2.1:443 ", " restricts"
	for _, test := range []struct {
		name, text string
		want       []string
	}{
		{"on its own line", "backend b\n" + away + "ssl curves prime256v1\n", []string{"server curves prime256v1" + bad}},
		{"with ML-KEM", "backend b\n" + away + "ssl curves X25519MLKEM768:X25519\n", []string{"server curves X25519MLKEM768:X25519"}},
		{"no TLS", "global\n ssl-default-server-curves prime256v1\nbackend b\n default-server curves X25519\n" + away + "curves prime256v1\n", nil},
		{"TLS taken back", "backend b\n default-server ssl curves prime256v1\n" + away + "no-ssl\n", nil},
		{"on this machine", "backend b\n server s 127.0.0.1:443 ssl no-tlsv13\n", []string{"server no-tlsv13  local" + bad}},
		{"a health check alone", "backend b\n" + away + "check check-ssl curves prime256v1\n", nil},

		{"for every server", "global\n ssl-default-server-curves prime256v1\n ssl-default-server-options ssl-min-ver TLSv1.2 no-tlsv13\n" +
			" ssl-default-server-sigalgs RSA+SHA256\n ssl-default-server-ciphers\nbackend b\n" + away + "ssl\n",
			[]string{"ssl-default-server-curves prime256v1" + bad, "ssl-default-server-options ssl-min-ver TLSv1.2",
				"ssl-default-server-options no-tlsv13 " + bad}},
		{"every server sets its own", "global\n ssl-default-server-curves prime256v1\nbackend b\n" + away + "ssl curves X25519MLKEM768\n",
			[]string{"server curves X25519MLKEM768"}},
		{"after the servers", "backend b\n" + away + "ssl\nglobal\n ssl-default-server-curves prime256v1\n",
			[]string{"ssl-default-server-curves prime256v1" + bad}},
		{"those for clients do not count", "global\n ssl-default-bind-curves prime256v1\nbackend b\n" + away + "ssl\n", nil},

		{"one far, one near", "backend b\n default-server ssl curves prime256v1\n server a 127.0.0.1:1\n" + away + "\n",
			[]string{"default-server curves prime256v1" + bad}},
		{"near only", "backend b\n default-server ssl curves prime256v1\n server a 127.0.0.1:1\n",
			[]string{"default-server curves prime256v1 local" + bad}},
		{"replaced by the server", "backend b\n default-server ssl curves prime256v1\n" + away + "curves X25519MLKEM768\n",
			[]string{"server curves X25519MLKEM768"}},
		{"after the server", "backend b\n" + away + "ssl\n default-server curves prime256v1\n", nil},
		{"HAProxy goes on without this one", "backend b\n default-server ssl no-tlsv13\n" + away + "\n", nil},
		{"but not this one", "backend b\n default-server ssl force-tlsv12\n" + away + "\n",
			[]string{"default-server force-tlsv12 " + bad}},

		{"from defaults", "defaults\n default-server ssl curves prime256v1\nbackend b\n default-server ssl-max-ver TLSv1.2\n" + away + "\n",
			[]string{"default-server curves prime256v1" + bad, "default-server ssl-max-ver TLSv1.2" + bad}},
		{"one section's are not the next one's", "backend a\n default-server ssl curves prime256v1\nbackend b\n" + away + "ssl\n", nil},
		{"later defaults start afresh", "defaults\n default-server ssl curves prime256v1\ndefaults\n mode http\nbackend b\n" + away + "ssl\n", nil},
		{"named defaults", "defaults one\n default-server ssl curves prime256v1\ndefaults two\n mode tcp\n" +
			"defaults three from one\n default-server ssl-min-ver TLSv1.2\nlisten b from three\n" + away + "\nbackend c from two\n" + away + "ssl\n",
			[]string{"default-server curves prime256v1" + bad, "default-server ssl-min-ver TLSv1.2"}},
		{"not for peers and rings", "defaults\n default-server ssl curves prime256v1\npeers p\n" + away + "ssl\nring r\n" + away + "ssl\n", nil},

		{"peers' own", "peers p\n default-server ssl\n server me\n peer o 192.0.2.1:1 curves X25519\n",
			[]string{"peer curves X25519" + bad}},
		{"a template", "backend b\n server-template t 3 web.example.com:443 ssl curves X25519\n server-template t 3\n",
			[]string{"server-template curves X25519" + bad}},
	} {
		expect(t, test.name, map[string]string{program: "", config: test.text}, test.want...)
	}
}

func TestHAProxyServerAddresses(t *testing.T) {
	for address, local := range map[string]bool{
		"127.0.0.1:443": true, "127.0.0.1": true, "localhost:+1": true, "[::1]:443": true, "::1": true, "::1:443": true,
		"/run/s.sock": true, "unix@s.sock": true, "ipv4@127.0.0.1:443": true, "abns@x": true,
		"192.0.2.1:443": false, "192.0.2.1": false, "web.example.com:443": false, "${WEB}:443": false,
		"[2001:db8::1]:443": false, "": false, ":443": false, "ipv4@": false, "rhttp@name": false,
	} {
		if got := localServer(address); got != local {
			t.Errorf("%q: local %t, want %t", address, got, local)
		}
	}
}
