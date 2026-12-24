package servicesettings

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t testing.TB, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRead(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/sbin/nginx", "")
	write(t, root, "/etc/nginx/nginx.conf", "server {\n  ssl_protocols TLSv1.2; ssl_ciphers HIGH;\n  # ssl_ecdh_curve x;\n  ssl_conf_command Options NoTicket;\n  ssl_conf_command Groups \"X25519\";\n}\n")
	// Apache's files are there, but Apache is not installed.
	write(t, root, "/etc/httpd/conf/httpd.conf", "SSLProtocol TLSv1.2\n")
	got := []string{}
	for _, s := range read(root) {
		got = append(got, s.Name+" "+s.Value)
		if s.File != "/etc/nginx/nginx.conf" || s.Line == 0 {
			t.Errorf("%+v", s)
		}
	}
	want := []string{"ssl_protocols TLSv1.2", "ssl_ciphers HIGH", "ssl_conf_command Groups X25519"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// FreeBSD's Apache names included files from /usr/local, not from the folder
// of httpd.conf.
func TestReadFreeBSDApache(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/sbin/httpd", "")
	write(t, root, "/usr/local/etc/apache24/httpd.conf", "Include etc/apache24/Includes/*.conf\n")
	write(t, root, "/usr/local/etc/apache24/Includes/a.conf", "SSLProtocol TLSv1.2\n")
	if got := read(root); len(got) != 1 || !strings.HasSuffix(got[0].File, "/Includes/a.conf") {
		t.Errorf("got %+v", got)
	}
}
