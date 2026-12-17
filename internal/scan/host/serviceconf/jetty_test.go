package serviceconf

import (
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// obfuscate is Jetty's Password.obfuscate, to make the settings the way
// Jetty's own tool does.
func obfuscate(text string) string {
	b := []byte(text)
	var out strings.Builder
	out.WriteString("OBF:")
	for i := range b {
		b1, b2 := b[i], b[len(b)-i-1]
		var x string
		if b1 >= 0x80 || b2 >= 0x80 {
			x = strconv.FormatInt(int64(b1)*256+int64(b2), 36)
			out.WriteString("U" + strings.Repeat("0", 4-len(x)) + x)
			continue
		}
		x = strconv.FormatInt(int64(127+int(b1)+int(b2))*256+int64(127+int(b1)-int(b2)), 36)
		out.WriteString(strings.Repeat("0", 4-len(x)) + x)
	}
	return out.String()
}

func TestJettyPasswords(t *testing.T) {
	for _, plain := range []string{"changeit", "p@ss w0rd!", "a", "storepwd"} {
		got, ok := jettyPassword(obfuscate(plain))
		if !ok || got != plain {
			t.Errorf("%q came back as %q (%v)", plain, got, ok)
		}
	}
	// A string as Jetty's own documentation shows it.
	if got, ok := jettyPassword("OBF:1v2j1uum1xtv1zej1zer1xtn1uvk1v1v"); !ok || got != "password" {
		t.Errorf("documented string: %q %v", got, ok)
	}
	if got, ok := jettyPassword("changeit"); !ok || got != "changeit" {
		t.Error("a plain password")
	}
	for _, unreadable := range []string{"", "CRYPT:abcd", "MD5:0123", "OBF:zz", "OBF:", "OBF:1v2"} {
		if _, ok := jettyPassword(unreadable); ok {
			t.Errorf("%q was read", unreadable)
		}
	}
}

func jettyBase(t *testing.T, ini string) string {
	t.Helper()
	root := t.TempDir()
	store, err := os.ReadFile("../certread/testdata/java-aes.p12") // password "changeit"
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, "/srv/jetty/etc/keystore.p12", string(store))
	write(t, root, "/srv/jetty/start.d/ssl.ini", ini)
	return root
}

func TestJettyPortsOpensKeystore(t *testing.T) {
	for name, ini := range map[string]string{
		"plain":      "--module=ssl\njetty.ssl.port=7446\njetty.sslContext.keyStorePassword=changeit\n",
		"obfuscated": "# comment\n--modules=ssl,https\njetty.ssl.port = 7446\njetty.sslContext.keyStorePath=etc/keystore.p12\njetty.sslContext.keyStorePassword=" + obfuscate("changeit") + "\n",
		"key only":   "--module=ssl\njetty.ssl.port=7446\njetty.sslContext.keyStorePassword=wrong\njetty.sslContext.keyManagerPassword=changeit\n",
	} {
		root := jettyBase(t, ini)
		got := describe(JettyPorts(root, "/srv/jetty"))
		if want := []string{"7446: shop.example.com blog.example.com"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestJettyPortsWithoutAWorkingPassword(t *testing.T) {
	// The port is known, the names are not.
	for name, ini := range map[string]string{
		"wrong":        "--module=ssl\njetty.ssl.port=7446\njetty.sslContext.keyStorePassword=nope\n",
		"none":         "--module=ssl\njetty.ssl.port=7446\n",
		"unreadable":   "--module=ssl\njetty.ssl.port=7446\njetty.sslContext.keyStorePassword=CRYPT:abc\n",
		"default port": "--modules=ssl\n",
	} {
		root := jettyBase(t, ini)
		got := describe(JettyPorts(root, "/srv/jetty"))
		want := "7446: "
		if name == "default port" {
			want = "8443: "
		}
		if !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	if JettyPorts(jettyBase(t, "jetty.http.port=8080\n"), "/srv/jetty") != nil || JettyPorts(t.TempDir(), "/nowhere") != nil || JettyPorts("", "") != nil {
		t.Error("a Jetty without TLS settings gave a port")
	}
}
