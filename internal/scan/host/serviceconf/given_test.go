package serviceconf

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// started gives what is kept of a program that was started like this, as in a report.
func started(program string, arguments []string) (start NamedStart, kept string) {
	settings := map[string]string{}
	for _, setting := range NamedSettings() {
		if setting.UsedBy(processreport.Program{Name: program}) {
			if value := setting.Value(processreport.Start{Arguments: arguments, Folder: "/srv"}); value != "" {
				settings[setting.Name] = value
				kept += value
			}
		}
	}
	for _, starts := range NamedIn([]processreport.Process{{Program: "/usr/sbin/" + program, Settings: settings}}) {
		return starts[0], kept
	}
	return NamedStart{}, kept
}

// Each was tried with the program itself (given.go).
func TestGivenOnCommandLine(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ line, given, files string }{
		{"postgres -c ssl=on --SSL_max-protocol-version=TLSv1.2 -cssl_groups=X25519 -c shared_buffers=1", "ssl=on ssl_max_protocol_version=TLSv1.2 ssl_groups=X25519", ""},
		{"postgres -l -i -p 5432 -D /data", "ssl=on listen_addresses=* data_directory=/data", "/data/postgresql.conf"},
		{"postgres -h 127.0.0.1 -D /data -c config_file=/etc/p.conf", "listen_addresses=127.0.0.1 data_directory=/data", "/etc/p.conf"},
		{"postgres -D/data/", "", "/data/postgresql.conf"},
		{"postgres: checkpointer", "", ""},
		{"postgres -c", "", ""},
		{"mysqld --tls-version=TLSv1.2 --loose_mysqlx-tls_kex=X25519 --user=u --password=secret", "tls_version=TLSv1.2 mysqlx_tls_kex=X25519", ""},
		{"mariadbd --defaults-file=/a/my.cnf --ssl-cipher AES --skip-networking", "ssl_cipher=AES skip_networking=", "/a/my.cnf"},
		{"mysqld --persisted-globals-load=OFF --bind-address=::1", "persisted_globals_load=OFF bind_address=::1", ""},
		{"mysqld --skip-persisted-globals-load --disable-force_pqc --enable-mysqlx", "persisted_globals_load=OFF force_pqc=OFF mysqlx=ON", ""},
		{"mysqld --skip-name-resolve", "", ""},
		{"redis-server /a.conf --requirepass secret --tls-protocols TLSv1.2 TLSv1.3 --TLS-Port 6379 --port 0", "tls-protocols=TLSv1.2 TLSv1.3 tls-port=6379", "/a.conf"},
		{"valkey-server --tls-groups X25519", "tls-groups=X25519", ""},
		{"redis-server *:6379", "", "/srv/*:6379"}, // a title: no such file is there
		{"sshd: /usr/sbin/sshd -o KexAlgorithms=a,b -o Ciphers c -oMACs=d -h /k -p 22 -o Banner=/x [listener] 0 of 10-100 startups",
			"kexalgorithms=a,b ciphers=c macs=d hostkey=/k port=22", ""},
		{"sshd -D -oPort=23 -c /cert -f /s/two", "port=23 hostcertificate=/cert", "/s/two"},
		{"sshd: somebody [priv]", "", ""},
	} {
		arguments := strings.Fields(test.line)
		program := strings.TrimSuffix(arguments[0], ":")
		start, kept := started(program, arguments)
		given := []string{}
		for _, one := range start.Given {
			given = append(given, one.Name+"="+one.Value)
		}
		if got := strings.Join(given, " "); got != test.given {
			t.Errorf("%s: given %q, want %q", test.line, got, test.given)
		}
		if got := strings.Join(start.Files, " "); got != test.files {
			t.Errorf("%s: files %q, want %q", test.line, got, test.files)
		}
		if strings.Contains(kept, "secret") {
			t.Errorf("%s: kept %s", test.line, kept)
		}
	}
	// With its quotes, before sshd has written its title.
	if start, _ := started("sshd", []string{"sshd", "-o", `Ciphers "a,b"`}); !slices.Equal(start.Given, []Given{{"ciphers", "a,b"}}) {
		t.Errorf("got %v", start.Given)
	}
	for _, test := range []struct {
		line string
		want []string
	}{
		{"httpd -DFOREGROUND -D TLS", []string{"FOREGROUND", "TLS"}},
		{"httpd -k start", []string{}}, // known to be none
		{"httpd -DTLS -C DefineOTHER", nil},
		{"exim4 -bd -DTLS -DPASS=secret", []string{"TLS", "PASS"}},
		{"exim4 -bd", nil},
	} {
		arguments := strings.Fields(test.line)
		if start, kept := started(arguments[0], arguments); !reflect.DeepEqual(start.Defined, test.want) || strings.Contains(kept, "secret") {
			t.Errorf("%s: got %#v of %s, want %#v", test.line, start.Defined, kept, test.want)
		}
	}
}

// Of Envoy's text only the conclusion is kept.
func TestGivenToEnvoy(t *testing.T) {
	t.Parallel()
	text := `static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_certificates: [{ private_key: { inline_string: "secret" } }]
            tls_params: { ecdh_curves: [X25519] }
`
	start, kept := started("envoy", []string{"envoy", "--config-yaml", text})
	if strings.Contains(kept, "secret") || !strings.Contains(kept, "X25519") {
		t.Errorf("kept %s", kept)
	}
	root := t.TempDir()
	write(t, root, "/etc/envoy/envoy.yaml", text) // which Envoy then does not read
	named := Named{Envoy.Name: {start}}
	configs := []EnvoyConfig{}
	for _, layout := range named.Layouts(root, Envoy) {
		configs = append(configs, EnvoyConfigs(root, layout)...)
	}
	if len(configs) != 1 || configs[0].Path != CommandLine || !reflect.DeepEqual(configs[0].TCP.Options, []EnvoyOption{{Name: "ecdh_curves", Values: []string{"X25519"}}}) {
		t.Errorf("got %+v", configs)
	}
	if _, kept := started("envoy", []string{"envoy", "--config-yaml", "admin: {}"}); strings.TrimSpace(kept) != "/srv" { // only its folder
		t.Errorf("no TLS, and kept %s", kept)
	}
}

// The command line comes after the files, and alone if the service then reads none.
func TestGivenLayouts(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/etc/mysql/my.cnf", "[client]\ntls_version=no\n[mysqld]\ntls_version=TLSv1.3\n")
	write(t, root, "/etc/redis/redis.conf", "tls-protocols TLSv1.3\n")
	write(t, root, "/etc/apache2/apache2.conf", "<IfDefine TLS>\nListen 443\n</IfDefine>\n<IfDefine OTHER>\nListen 444\n</IfDefine>\n")
	write(t, root, "/etc/exim4/exim4.conf", "TLS = file\n.ifdef TLS\ntls_eccurve = X25519\n.else\ntls_eccurve = no\n.endif\n.ifdef OTHER\ntls_certificate = /no\n.endif\n")
	for _, test := range []struct {
		layout Layout
		start  NamedStart
		want   string
	}{
		{MariaDB, NamedStart{Program: "/usr/sbin/mysqld", Given: []Given{{"tls_version", "TLSv1.2"}}}, "tls_version=TLSv1.3 (/etc/mysql/my.cnf), tls_version=TLSv1.2 (the command line)"},
		{MariaDB, NamedStart{Program: "/opt/mysqld", Given: []Given{{"tls_version", "TLSv1.2"}}}, ""}, // its files are not known
		{Redis, NamedStart{Program: "/opt/redis-server", Given: []Given{{"tls-port", "1"}}}, "tls-port=1 (the command line)"},
		{Redis, NamedStart{Program: "/opt/redis-server", Files: []string{"/gone"}, Given: []Given{{"tls-port", "1"}}}, ""},
		{Apache, NamedStart{Program: "/usr/sbin/apache2", Defined: []string{"TLS"}}, "listen=443 (/etc/apache2/apache2.conf)"},
		{Apache, NamedStart{Program: "/usr/sbin/apache2", Defined: []string{}}, ""},
		{Exim, NamedStart{Program: "/usr/sbin/exim4", Defined: []string{"TLS"}}, "tls_eccurve=X25519 (/etc/exim4/exim4.conf)"},
		{Exim, NamedStart{Program: "/usr/sbin/exim4"}, ""},
	} {
		got := []string{}
		for _, layout := range (Named{test.layout.Name: {test.start}}).Layouts(root, test.layout) {
			for _, config := range layout.Open(root) {
				for _, line := range config.InOrder() {
					if !strings.ContainsAny(line.Word, "<") {
						got = append(got, line.Word+"="+strings.Join(line.Values, " ")+" ("+line.Path+")")
					}
				}
			}
		}
		if strings.Join(got, ", ") != test.want {
			t.Errorf("%s: got %q, want %q", test.layout.Name, got, test.want)
		}
	}
}

// Whatever is on a command line, only settings of these names are kept.
func FuzzGiven(f *testing.F) {
	for _, line := range []string{"x -c ssl=on --a=b -D /d", "x --tls-version=1 --skip-x", "x --tls-port 1 2 --requirepass 3", "sshd: x -o Ciphers a -h /k [listener]", "x -DA=b", "x -oCiphers"} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, option := range givenOptions {
			var start NamedStart
			text, err := json.Marshal(option.keep(strings.Split(line, " ")))
			if err != nil || option.take(&start, text) != nil {
				t.Fatalf("%s: %q cannot be kept", option.service, line)
			}
			for _, one := range start.Given {
				if !slices.Contains(postgresKept, one.Name) && one.Name != "data_directory" && !keptOfMySQL(one.Name) && !slices.Contains(redisKept, one.Name) && !slices.Contains(sshdKept, one.Name) {
					t.Errorf("%s: kept %q", option.service, one.Name)
				}
			}
		}
	})
}
