package servicesettings

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// The lists built into stunnel 5.72 (AlmaLinux 10) and 5.82 (FreeBSD 15.1), as
// they stand in the program: a text with a zero byte on each side.
const (
	stunnel572 = "\x7fELF\x00P-256:P-521:P-384\x00X25519:P-256:X448:P-521:P-384\x00P-256:P-521:P-38X25519:P-256:X44448:P-521:P-384\x00"
	stunnel582 = "\x7fELF\x00X25519MLKEM768:X25519:P-256:X448:P-521:P-384\x00"
)

func TestOpenVPN(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, config string
		want         []string
	}{
		{"nothing set", "server 10.8.0.0 255.255.255.0\ncert a.pem\n", []string{}},
		{"classical", "tls-groups X25519:secp256r1\n", []string{"tls-groups X25519:secp256r1 restricts"}},
		{"ML-KEM named", "tls-groups X25519MLKEM768:X25519\n", []string{"tls-groups X25519MLKEM768:X25519"}},
		{"the last counts", "tls-groups X25519\ntls-groups X25519MLKEM768\n", []string{"tls-groups X25519MLKEM768"}},
		{"as on the command line", "--tls-version-max 1.2 # words\n", []string{"tls-version-max 1.2 restricts"}},
		{"in quotes", "tls-version-max \"1.2\" ; words\n", []string{"tls-version-max 1.2 restricts"}},
		{"the oldest", "tls-version-max 1.0\n", []string{"tls-version-max 1.0 restricts"}},
		{"TLS 1.3 at most", "tls-version-max 1.3\n", []string{"tls-version-max 1.3"}},
		{"at least", "tls-version-min 1.2 or-highest\n", []string{"tls-version-min 1.2"}},
		{"ignored by OpenSSL 3", "ecdh-curve prime256v1\n", []string{}},
		{"commented out", ";tls-version-max 1.2\n#tls-groups X25519\n", []string{}},
		{"a shared key, no TLS", "secret static.key\ntls-groups X25519\n", []string{}},
		{"this machine only", "local 127.0.0.1\ntls-groups X25519\n", []string{"tls-groups X25519 local restricts"}},
		{"another file", "config more.inc\n", []string{"tls-version-max 1.2 restricts"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/etc/openvpn/client/home.conf", test.config)
			write(t, root, "/etc/openvpn/client/more.inc", "tls-version-max 1.2\n")
			if got := found(root); len(got) != 0 {
				t.Errorf("read without the program: %q", got)
			}
			write(t, root, "/usr/sbin/openvpn", "")
			if got := found(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

func TestStunnel(t *testing.T) {
	t.Parallel()
	const server = "[web]\naccept = 443\nconnect = 80\n"
	for _, test := range []struct {
		name, program, config string
		want                  []string
	}{
		{"an old default", stunnel572, server, []string{"curves X25519:P-256:X448:P-521:P-384 default restricts"}},
		{"a new default", stunnel582, server, []string{"curves X25519MLKEM768:X25519:P-256:X448:P-521:P-384 default"}},
		{"an unknown default", "", server, []string{}},
		{"an empty file", stunnel572, "\n; nothing\n", []string{}},
		{"set for every service", stunnel572, "curves = X25519MLKEM768:X25519\n" + server, []string{"curves X25519MLKEM768:X25519"}},
		{"set for one", stunnel582, server + "curve = P-256\n", []string{"curve P-256 restricts"}},
		{"set for one of two", stunnel572, server + "curves = X25519MLKEM768\n[mail]\naccept = 465\n",
			[]string{"curves X25519MLKEM768", "curves X25519:P-256:X448:P-521:P-384 default restricts"}},
		{"a client", stunnel572, "client = yes\n[out]\naccept = 127.0.0.1:25\nconnect = mail.example.com:465\n",
			[]string{"curves X25519:P-256:X448:P-521:P-384 default restricts"}},
		{"a server for this machine", stunnel572, "[a]\naccept = 127.0.0.1:443\nconnect = example.com:80\n",
			[]string{"curves X25519:P-256:X448:P-521:P-384 default local restricts"}},
		{"a client of this machine", stunnel582, "sslVersion = TLSv1.2\n[a]\nclient = yes\naccept = 25\nconnect = 465\n",
			[]string{"sslversion TLSv1.2 local restricts", "curves X25519MLKEM768:X25519:P-256:X448:P-521:P-384 default local"}},
		{"one of two local", stunnel582, "sslVersionMax=TLSv1.2\ncurves = X25519MLKEM768\n[a]\naccept = ::1:1\n[b]\naccept = :::2\n",
			[]string{"sslversionmax TLSv1.2 restricts", "curves X25519MLKEM768"}},
		{"a Unix socket", "", "[a]\naccept = /run/a.sock\nsslVersion = TLSv1.1\n", []string{"sslversion TLSv1.1 local restricts"}},
		{"started by inetd", stunnel572, "cert = /a.pem\nexec = /bin/x\n", []string{"curves X25519:P-256:X448:P-521:P-384 default restricts"}},
		{"every version", "", server + "sslVersion = all\nsslVersionMax = TLSv1.3\n", []string{"sslversion all", "sslversionmax TLSv1.3"}},
		{"options", "", server + "options = NO_TLSv1_3\noptions = NO_SSLv3\noptions = CIPHER_SERVER_PREFERENCE\n",
			[]string{"options NO_TLSv1_3 restricts", "options NO_SSLv3"}},
		{"OpenSSL's own commands", "", server + "config = MaxProtocol:TLSv1.2\nconfig = Groups:X25519\n", []string{"config MaxProtocol:TLSv1.2 restricts"}},
		{"a folder of parts", "", "include = parts.d\n", []string{"sslversionmax TLSv1.2 restricts"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/etc/stunnel/stunnel.conf", test.config)
			write(t, root, "/etc/stunnel/parts.d/web.conf", server+"sslVersionMax = TLSv1.2\n")
			if got := found(root); len(got) != 0 {
				t.Errorf("read without the program: %q", got)
			}
			write(t, root, "/usr/bin/stunnel", test.program)
			if got := found(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

// Two programs with different lists: which one a configuration is for cannot
// be told, so neither list is given.
func TestStunnelTwoPrograms(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/etc/stunnel/a.conf", "[a]\naccept = 443\n")
	write(t, root, "/usr/bin/stunnel", stunnel572)
	write(t, root, "/usr/bin/stunnel4", stunnel572)
	if got := found(root); len(got) != 1 {
		t.Errorf("the same list twice: %q", got)
	}
	write(t, root, "/usr/local/bin/stunnel", stunnel582)
	if got := found(root); len(got) != 0 {
		t.Errorf("two lists: %q", got)
	}
}

// What a reader is told: the default is named as one, with a line to add.
func TestStunnelDefaultAdvice(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/etc/stunnel/a.conf", "[a]\naccept = 443\n")
	write(t, root, "/usr/bin/stunnel", stunnel572)
	parts := servicesettings.Subject{}.Stacks(&hostreport.Report{ServiceSettings: read(root)})
	if len(parts) != 1 {
		t.Fatalf("%d parts", len(parts))
	}
	for _, want := range []string{"`curves` is not set, and its default (`X25519:P-256:X448:P-521:P-384`) allows no ML-KEM group", "set `curves = X25519MLKEM768:"} {
		if !strings.Contains(parts[0].Why, want) {
			t.Errorf("%q lacks %q", parts[0].Why, want)
		}
	}
}

// The versions switched on by name go to the policy.
func TestTunnelVersions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/usr/sbin/openvpn", "")
	write(t, root, "/etc/openvpn/a.conf", "tls-version-min 1.0\n")
	write(t, root, "/usr/bin/stunnel", "")
	write(t, root, "/etc/stunnel/a.conf", "sslVersionMin = TLSv1.1\noptions = -NO_SSLv3\noptions = NO_TLSv1_2\n[a]\naccept = 1\n")
	got := []string{}
	for _, s := range read(root) {
		got = append(got, servicesettings.VersionsNamed(s)...)
	}
	if want := []string{"TLS 1.0", "TLS 1.1", "SSL 3.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
