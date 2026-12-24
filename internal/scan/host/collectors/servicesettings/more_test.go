package servicesettings

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// fileTest is one configuration, and what is found in it (see found).
type fileTest struct {
	name, config string
	want         []string
}

// tryFiles reads each configuration as the given file of a program, and first
// checks that nothing is read when the program is not there.
func tryFiles(t *testing.T, program, file string, tests []fileTest) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, file, test.config)
			if got := found(root); len(got) != 0 {
				t.Errorf("read without the program: %q", got)
			}
			write(t, root, program, "")
			if got := found(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

func TestLighttpd(t *testing.T) {
	t.Parallel()
	const on = "ssl.engine = \"enable\"\n"
	const command = "ssl.openssl.ssl-conf-cmd"
	tryFiles(t, "/usr/sbin/lighttpd", "/etc/lighttpd/lighttpd.conf", []fileTest{
		{"no TLS", command + ` = ("Groups" => "P-256")`, []string{}},
		{"TLS off", "ssl.engine = \"disable\"\n" + command + ` = ("Groups" => "P-256")`, []string{}},
		{"nothing set", on, []string{}},
		{"classical", on + command + ` = ("Groups" => "P-256:X25519")`, []string{command + " Groups P-256:X25519 restricts"}},
		{"ML-KEM named", on + command + ` = ("Curves" => "X25519MLKEM768:X25519")`, []string{command + " Curves X25519MLKEM768:X25519"}},
		{"several, over lines", on + command + " += (\n  \"MinProtocol\" => \"TLSv1.2\", # at least\n  \"MaxProtocol\" => \"TLSv1.2\",\n  \"Options\" => \"-SessionTicket\")\n",
			[]string{command + " MinProtocol TLSv1.2", command + " MaxProtocol TLSv1.2 restricts"}},
		{"TLS 1.3 left out", on + command + ` = ("Protocol" => "-ALL, TLSv1.2")`, []string{command + " Protocol -ALL, TLSv1.2 restricts"}},
		{"TLS 1.3 named", on + command + ` = ("Protocol" => "-ALL, TLSv1.2, TLSv1.3")`, []string{command + " Protocol -ALL, TLSv1.2, TLSv1.3"}},
		{"only old ones off", on + command + ` = ("Protocol" => "-TLSv1, -TLSv1.1")`, []string{command + " Protocol -TLSv1, -TLSv1.1"}},
		{"without effect", on + "ssl.ec-curve = \"secp384r1\"\n", []string{}},
		{"this machine only", "server.bind = \"127.0.0.1\"\n" + on + command + ` = ("Groups" => "P-256")`, []string{command + " Groups P-256 local restricts"}},
		{"and another address", "server.bind = \"127.0.0.1\"\n$SERVER[\"socket\"] == \"*:443\" {\n" + on + command + " = (\"Groups\" => \"P-256\")\n}\n",
			[]string{command + " Groups P-256 restricts"}},
	})
}

// lighttpd's own files name others with a variable and a "+".
func TestLighttpdIncludes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/usr/sbin/lighttpd", "")
	write(t, root, "/etc/lighttpd/lighttpd.conf", "var.conf_dir    = \"/etc/lighttpd\"\ninclude conf_dir + \"/modules.conf\"\ninclude \"vhosts.d/*.conf\"\n")
	write(t, root, "/etc/lighttpd/modules.conf", "include conf_dir +\n  \"/conf.d/tls.conf\"\n")
	write(t, root, "/etc/lighttpd/conf.d/tls.conf", "ssl.engine = \"enable\"\n")
	write(t, root, "/etc/lighttpd/vhosts.d/a.conf", "\n\nssl.openssl.ssl-conf-cmd = (\"MaxProtocol\" => \"TLSv1.2\")\n")
	settings := read(root)
	if len(settings) != 1 || settings[0].File != "/etc/lighttpd/vhosts.d/a.conf" || settings[0].Line != 3 {
		t.Errorf("got %+v", settings)
	}
}

func TestRedis(t *testing.T) {
	t.Parallel()
	tests := []fileTest{
		{"TLS off", "port 6379\ntls-protocols \"TLSv1.2\"\n", []string{}},
		{"TLS port 0", "tls-port 0\ntls-protocols \"TLSv1.2\"\n", []string{}},
		{"nothing set", "tls-port 6379\n", []string{}},
		{"TLS 1.2 only", "tls-port 6379\ntls-protocols \"TLSv1.2\"\n", []string{"tls-protocols TLSv1.2 restricts"}},
		{"with TLS 1.3", "tls-port 6379\ntls-protocols \"TLSv1.2 tlsv1.3\"\n", []string{"tls-protocols TLSv1.2 tlsv1.3"}},
		{"set to nothing", "tls-port 6379\ntls-protocols \"\"\ntls-groups \"\"\n", []string{"tls-protocols ", "tls-groups "}},
		{"classical", "tls-port 6379\ntls-groups prime256v1\n", []string{"tls-groups prime256v1 restricts"}},
		{"ML-KEM named", "tls-port 6379\ntls-groups X25519MLKEM768:X25519\n", []string{"tls-groups X25519MLKEM768:X25519"}},
		{"the last counts", "tls-port 6379\ntls-protocols TLSv1.2\ntls-protocols TLSv1.3\n", []string{"tls-protocols TLSv1.3"}},
		{"this machine only", "bind 127.0.0.1 -::1\ntls-port 6379\ntls-protocols TLSv1.2\n", []string{"tls-protocols TLSv1.2 local restricts"}},
		{"and another address", "bind 127.0.0.1 192.0.2.1\ntls-port 6379\ntls-protocols TLSv1.2\n", []string{"tls-protocols TLSv1.2 restricts"}},
		{"to other servers", "bind 127.0.0.1\ntls-replication yes\ntls-protocols TLSv1.2\n", []string{"tls-protocols TLSv1.2 restricts"}},
	}
	tryFiles(t, "/usr/local/bin/redis-server", "/usr/local/etc/redis.conf", tests)
	tryFiles(t, "/usr/bin/valkey-server", "/etc/valkey/valkey.conf", tests)
}

func TestCoturn(t *testing.T) {
	t.Parallel()
	const cert = "cert=/a.pem\npkey=/b.pem\n"
	tryFiles(t, "/usr/bin/turnserver", "/etc/coturn/turnserver.conf", []fileTest{
		{"no certificate", "ec-curve-name=prime256v1\n", []string{}},
		{"nothing set", cert, []string{}},
		{"a curve", cert + "ec-curve-name=secp384r1\ncipher-list=\"DEFAULT\"\n", []string{"ec-curve-name secp384r1 restricts", "cipher-list DEFAULT"}},
		{"an ML-KEM name is refused", cert + "ec-curve-name=X25519MLKEM768\n", []string{"ec-curve-name X25519MLKEM768 restricts"}},
		{"DTLS still on", cert + "no-tls\nec-curve-name=secp384r1\n", []string{"ec-curve-name secp384r1 restricts"}},
		{"neither", cert + "no-tls\nno-dtls\nec-curve-name=secp384r1\n", []string{}},
		{"this machine only", cert + "listening-ip=127.0.0.1\nlistening-ip=::1\nec-curve-name=secp384r1\n", []string{"ec-curve-name secp384r1 local restricts"}},
		{"and another address", cert + "listening-ip=127.0.0.1\nlistening-ip=192.0.2.1\nec-curve-name=secp384r1\n", []string{"ec-curve-name secp384r1 restricts"}},
	})
}

func TestSquid(t *testing.T) {
	t.Parallel()
	tests := []fileTest{
		{"no TLS", "http_port 3128 options=NO_TLSv1_3\n", []string{}},
		{"nothing set", "https_port 3129 tls-cert=/a.pem\n", []string{}},
		{"TLS 1.3 off", "https_port 3129 tls-cert=/a.pem options=NO_SSLv3:NO_TLSv1_3\n", []string{"https_port options NO_SSLv3:NO_TLSv1_3 restricts"}},
		{"old ones off", "https_port 3129 options=NO_TLSv1,NO_TLSv1_1\n", []string{"https_port options NO_TLSv1,NO_TLSv1_1"}},
		{"TLS opened up", "http_port 3128 ssl-bump options=NO_TLSv1_3\n", []string{"http_port options NO_TLSv1_3 restricts"}},
		{"a curve", "https_port 3129 tls-dh=prime256v1:/dh.pem\n", []string{"https_port tls-dh prime256v1:/dh.pem restricts"}},
		{"a file alone", "https_port 3129 tls-dh=/dh.pem\n", []string{"https_port tls-dh /dh.pem"}},
		{"at least", "https_port 3129 tls-min-version=1.2 cipher=HIGH\n", []string{"https_port tls-min-version 1.2", "https_port cipher HIGH"}},
		{"this machine only", "https_port 127.0.0.1:3129 options=NO_TLSv1_3\n", []string{"https_port options NO_TLSv1_3 local restricts"}},
	}
	tryFiles(t, "/usr/sbin/squid", "/etc/squid/squid.conf", tests)

	// GnuTLS reads the options in another way.
	root := t.TempDir()
	write(t, root, "/etc/squid/squid.conf", tests[2].config)
	write(t, root, "/usr/sbin/squid", needing("libgnutls.so.30"))
	if got := found(root); len(got) != 0 {
		t.Errorf("built with GnuTLS: %q", got)
	}
}

// The versions that these settings switch on by name go to the policy.
func TestMoreVersions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for file, text := range map[string]string{
		"/usr/sbin/lighttpd": "", "/usr/sbin/squid": "", "/usr/bin/redis-server": "",
		"/etc/lighttpd/lighttpd.conf": "ssl.engine = \"enable\"\nssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1\", \"Protocol\" => \"-ALL, TLSv1.1, TLSv1.3\")\n",
		"/etc/squid/squid.conf":       "https_port 1 tls-min-version=1.0\n",
		"/etc/redis.conf":             "tls-port 1\ntls-protocols \"TLSv1.1 TLSv1.2\"\n",
	} {
		write(t, root, file, text)
	}
	got := map[string][]string{}
	for _, s := range read(root) {
		got[s.Service] = append(got[s.Service], servicesettings.VersionsNamed(s)...)
	}
	want := map[string][]string{"lighttpd": {"TLS 1.0", "TLS 1.1", "TLS 1.3"}, "Squid": {"TLS 1.0"}, "Redis": {"TLS 1.1", "TLS 1.2"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
