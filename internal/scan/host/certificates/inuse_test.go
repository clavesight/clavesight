package certificates

// Which certificate a service uses where its settings give less than all of it,
// and what is said of files that cannot be used.

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// pairs gives the certificate and key of each use.
func pairs(uses []ServiceUse) []string {
	got := []string{}
	for _, use := range uses {
		got = append(got, use.Certificate+" "+use.Key)
	}
	return got
}

func TestPostgreSQLInUse(t *testing.T) {
	const data = "/var/lib/pgsql/data"
	for name, c := range map[string]struct {
		settings, auto string // auto is what ALTER SYSTEM wrote
		want           []string
	}{
		"TLS off, as it is by default": {"ssl_cert_file = '/a.pem'\n", "", []string{}},
		"the usual key":                {"ssl = on\nssl_cert_file = '/a.pem'\n", "", []string{"/a.pem " + data + "/server.key"}},
		"another key":                  {"ssl = on\nssl_key_file = 'own.key'\n", "", []string{data + "/server.crt " + data + "/own.key"}},
		"ALTER SYSTEM":                 {"ssl = on\nssl_cert_file = '/a.pem'\n", "ssl_cert_file = '/b.pem'\n", []string{"/b.pem " + data + "/server.key"}},
		"on by ALTER SYSTEM":           {"", "ssl = 'on'\n", []string{data + "/server.crt " + data + "/server.key"}},
		"off by ALTER SYSTEM":          {"ssl = on\n", "ssl = 'off'\n", []string{}},
		"another data folder":          {"data_directory = '/d'\nssl = on\n", "ssl_cert_file = '/b.pem'\n", []string{"/d/server.crt /d/server.key"}},
	} {
		root := t.TempDir()
		write(t, root, data+"/postgresql.conf", []byte(c.settings))
		if c.auto != "" {
			write(t, root, data+"/postgresql.auto.conf", []byte(c.auto))
		}
		if got := pairs(ReadServices(root)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// crt-base was tried with HAProxy 3.0.5: it is the folder of the names in a
// crt-list as well.
func TestHAProxyFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/haproxy/haproxy.cfg", []byte("global\n crt-base /srv/certs\nfrontend a\n bind :443 ssl crt a.pem crt /srv/b.pem crt ${C}/c.pem crt\n bind :444 ssl crt-list /srv/list\n"))
	write(t, root, "/srv/list", []byte("d.pem [alpn h2] d.test\n/srv/e.pem\n"))
	want := []string{"/srv/certs/a.pem ", "/srv/b.pem ", "/srv/certs/d.pem ", "/srv/e.pem "}
	if got := pairs(ReadServices(root)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCockpitAndProsody(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"/etc/cockpit/ws-certs.d/1.cert", "/etc/cockpit/ws-certs.d/1.key", "/etc/cockpit/ws-certs.d/2.cert",
		"/etc/prosody/certs/a.crt", "/etc/prosody/certs/b.crt", "/etc/prosody/certs/b.key", "/usr/local/etc/prosody/certs/no.crt"} {
		write(t, root, name, nil)
	}
	// One of the folder's certificates is named by the configuration as well.
	write(t, root, "/etc/prosody/prosody.cfg.lua", []byte("ssl = {\n certificate = \"/etc/prosody/certs/b.crt\";\n key = \"/x.key\";\n}\n"))
	want := []string{"/etc/prosody/certs/b.crt /x.key", "/etc/cockpit/ws-certs.d/2.cert ", "/etc/prosody/certs/a.crt "}
	if got := pairs(ReadServices(root)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	write(t, root, "/etc/cockpit/ws-certs.d/2.key", nil)
	if got := pairs(ReadServices(root)); got[1] != "/etc/cockpit/ws-certs.d/2.cert /etc/cockpit/ws-certs.d/2.key" {
		t.Errorf("a key beside it: %q", got)
	}
}

// Files this user may not read are said to be so, as another user may.
func TestFilesNotPermitted(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs files that cannot be read")
	}
	root := t.TempDir()
	write(t, root, "/etc/ssl/certs/shut.crt", certPEM(t, "shut.test", false))
	write(t, root, "/etc/ssl/certs/open.crt", certPEM(t, "open.test", false))
	write(t, root, "/etc/ssl/private/x", nil)
	write(t, root, "/etc/nginx/nginx.conf", []byte("ssl_certificate /srv/web.pem;\nssl_certificate_key /srv/keys/web.key;\n"))
	write(t, root, "/srv/web.pem", certPEM(t, "web.test", false))
	write(t, root, "/srv/keys/web.key", nil)
	write(t, root, "/etc/vsftpd.conf", []byte("ssl_enable=YES\nrsa_cert_file=/srv/keys/ftp.pem\n"))
	for _, name := range []string{"/etc/ssl/certs/shut.crt", "/etc/ssl/private", "/srv/keys"} {
		full := filepath.Join(root, name)
		if err := os.Chmod(full, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(full, 0o700) })
	}
	result := ReadFiles(root, nil)
	if len(result.Certificates) != 2 {
		t.Fatalf("got %+v", result.Certificates)
	}
	for _, own := range result.Certificates {
		if own.Key != KeyUnknown || own.Provider != "" {
			t.Errorf("%s: %q %q", own.Store, own.Key, own.Provider)
		}
	}
	problems := strings.Join(result.Problems, "\n")
	if len(result.Problems) != 2 || !strings.Contains(problems, "could not read /etc/ssl/certs/shut.crt: ") ||
		!strings.Contains(problems, "/srv/keys/ftp.pem, which could not be read: permission denied (run as root)") {
		t.Errorf("problems: %q", problems)
	}
}

func TestServiceFiles(t *testing.T) {
	root := t.TempDir()
	leaf, middle := certPEM(t, "leaf.test", false), certPEM(t, "Middle", true)
	key := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	write(t, root, "/srv/chain.pem", append(append([]byte{}, leaf...), middle...))
	write(t, root, "/srv/both.pem", append(append([]byte{}, leaf...), key...))
	write(t, root, "/srv/top.pem", certPEM(t, "Top", true))
	write(t, root, "/srv/empty.pem", []byte("nothing"))
	write(t, root, "/etc/httpd/conf/httpd.conf", []byte("SSLCertificateFile /srv/chain.pem\nSSLCertificateChainFile /srv/top.pem\nSSLCertificateFile /srv/both.pem\nSSLCertificateFile /srv/none.pem\nSSLCertificateFile /srv/empty.pem\n"))
	result := ReadFiles(root, nil)
	// One certificate in two files: the copy with its key is the better answer.
	if len(result.Certificates) != 1 || result.Certificates[0].Key != KeyFile || result.Certificates[0].Provider != "/srv/both.pem" || len(result.Certificates[0].Services) != 1 {
		t.Errorf("got %+v", result.Certificates)
	}
	pool := []string{}
	for _, c := range result.Pool {
		pool = append(pool, c.Subject.CommonName)
	}
	if !reflect.DeepEqual(pool, []string{"Middle", "Top"}) {
		t.Errorf("issuers %q", pool)
	}
	if len(result.Problems) != 1 || !strings.Contains(result.Problems[0], "/srv/none.pem, which could not be read: it does not exist") {
		t.Errorf("problems %q", result.Problems)
	}
}

// Let's Encrypt keeps each certificate in a folder of its own.
func TestFilesListed(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"/f/README", "/f/top.pem", "/f/a.test/cert.pem", "/f/a.test/privkey.pem", "/f/a.test/notes.txt", "/f/a.test/x.pem/y", "/g/privkey.pem", "/g/A.CRT"} {
		write(t, root, name, nil)
	}
	if got := filesIn(root, certFolder{path: "/f", inSubfolders: true}); !reflect.DeepEqual(got, []string{"/f/a.test/cert.pem"}) {
		t.Errorf("in folders: %q", got)
	}
	if got := filesIn(root, certFolder{path: "/g"}); !reflect.DeepEqual(got, []string{"/g/A.CRT", "/g/privkey.pem"}) {
		t.Errorf("in one folder: %q", got)
	}
	if len(filesIn(root, certFolder{path: "/none"}))+len(filesIn(root, certFolder{path: "/none", inSubfolders: true})) != 0 {
		t.Error("a folder that is not there gave files")
	}
}

func TestSameUseOnce(t *testing.T) {
	list := []ServiceUse{}
	for _, use := range []ServiceUse{{Service: "a", Config: "1"}, {Service: "a", Config: "2"}, {Service: "b", Config: "1"}, {Service: "a", Config: "1", Port: 5}} {
		list = addService(list, use)
	}
	if len(list) != 3 {
		t.Errorf("got %+v", list)
	}
}

// Windows' other key providers, the CAs that other certificates' issuers are
// found among, and stores with no name of their own.
func TestWindowsStores(t *testing.T) {
	for _, name := range []string{"Microsoft Strong Cryptographic Provider", "Microsoft Base Cryptographic Provider v1.0", "Microsoft RSA SChannel Cryptographic Provider"} {
		data := binary.LittleEndian.AppendUint32(make([]byte, 4, 28), 28)
		data = append(data, make([]byte, 20)...)
		for _, unit := range name {
			data = binary.LittleEndian.AppendUint16(data, uint16(unit))
		}
		if where, provider := keyLocation(data); where != KeySoftware || provider != name {
			t.Errorf("%s: %q, %q", name, where, provider)
		}
	}
	block := certDER(t, "ca.test")
	result := Read(fakeRegistry{
		systemCertificates + `\CA\Certificates\A`:   property(32, block),
		systemCertificates + `\ROOT\Certificates\B`: property(32, []byte("bad")),
		systemCertificates + `\ROOT\Certificates\C`: property(11, nil),
	}, "HKLM", "machine")
	if len(result.Pool) != 1 || result.Pool[0].Subject.CommonName != "ca.test" || len(result.Certificates)+len(result.Problems) != 0 {
		t.Errorf("got %+v", result)
	}

	stores := fakeRegistry{}
	for i := 9; i > 0; i-- {
		stores[systemCertificates+`\Own Store\Certificates\`+strconv.Itoa(i)] = property(32, block)
	}
	stores[servicesKey+`\Zed\SystemCertificates\My\Certificates\A`] = property(32, block)
	stores[servicesKey+`\Alpha\SystemCertificates\My\Certificates\A`] = property(32, block)
	stores[systemCertificates+`\Own Store\Certificates\5`] = property(11, nil) // no certificate in it
	found, _ := ReadOtherStores(stores)
	got := []string{}
	for _, c := range found {
		got = append(got, strings.TrimSpace(c.Name+" "+c.NotRead))
	}
	own := "Own Store"
	want := []string{own, own, own, own, own + " certificate 5: no certificate", own, own, own, own, "Personal (service Alpha)", "Personal (service Zed)"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWindowsBindingsOddValues(t *testing.T) {
	hash, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f1011121314")
	one := httpKey + `\SslBindingInfo\`
	got := ReadWindowsServices(serviceRegistry{
		rdpKey + "|SSLCertificateSHA1Hash": hash[:19], // not a hash, and no port: nothing is set
		one + `no port|SslCertHash`:        hash,
		one + `1.2.3.4:5|SslCertHash`:      hash,
		one + `1.2.3.4:5|AppId`:            hash[:16],
		one + `1.2.3.4:6|SslCertHash`:      hash,
		one + `1.2.3.4:6|AppId`:            hash[:15],
		one + `1.2.3.4:7|AppId`:            hash[:16],
	})
	services := map[int]string{}
	for _, binding := range got {
		services[binding.Port] = binding.Service
	}
	want := map[int]string{0: "HTTP.sys binding", 5: "HTTP.sys binding (application 04030201-0605-0807-090a-0b0c0d0e0f10)", 6: "HTTP.sys binding"}
	if len(got) != 3 || !reflect.DeepEqual(services, want) {
		t.Errorf("got %+v", got)
	}

	// Remote Desktop's own store counts only if no certificate was chosen, and
	// only the machine's.
	const store = `HKLM\SOFTWARE\Microsoft\SystemCertificates\Remote Desktop`
	result := &Result{Certificates: []Own{{Owner: "machine", Store: store, Thumbprint: "AA"}, {Owner: "user S-1", Store: store}, {Owner: "machine", Thumbprint: "BB"}}}
	result.AttachWindowsServices([]WindowsBinding{{Service: "HTTP.sys binding", Thumbprint: "BB", Port: 9}})
	if a, b, c := result.Certificates[0].Services, result.Certificates[1].Services, result.Certificates[2].Services; len(a) != 1 || a[0].Port != 3389 || len(b) != 0 || len(c) != 1 {
		t.Errorf("got %+v", result.Certificates)
	}
	result.Certificates[0].Services = nil
	result.AttachWindowsServices([]WindowsBinding{{Service: remoteDesktop, Thumbprint: "BB"}})
	if len(result.Certificates[0].Services) != 0 {
		t.Error("the store's certificate was taken though another was chosen")
	}
}
