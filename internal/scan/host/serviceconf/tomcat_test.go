package serviceconf

import (
	"os"
	"reflect"
	"testing"
)

func TestTomcatPorts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/srv/tomcat/conf/server.xml", `<?xml version="1.0" encoding="ISO-8859-1"?>
<!-- a comment -->
<Server port="8005" shutdown="SHUTDOWN">
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" secure="true" />
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
      <SSLHostConfig hostName="shop.example.com" protocols="TLSv1.3">
        <Certificate certificateKeystoreFile="conf/shop.p12" />
      </SSLHostConfig>
      <SSLHostConfig hostName="Blog.Example.com" />
      <SSLHostConfig hostName="*.wild.example.com" />
      <SSLHostConfig />
    </Connector>
    <Connector port="${https.port}" SSLEnabled="true" />
    <Connector port="9443" SSLEnabled="true" />
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" />
    </Engine>
  </Service>
</Server>
`)
	got := describe(TomcatPorts(root, "/srv/tomcat"))
	want := []string{"8443: shop.example.com blog.example.com | skipped: a wildcard name", "9443: "}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if TomcatPorts(root, "/nowhere") != nil || TomcatPorts(root, "") != nil {
		t.Error("a folder without server.xml gave ports")
	}
}

// tomcatBase makes a Tomcat folder with the keystore and the server.xml.
func tomcatBase(t *testing.T, xml string) string {
	t.Helper()
	root := t.TempDir()
	store, err := os.ReadFile("../certread/testdata/java-aes.p12") // password "changeit"
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, "/srv/tomcat/conf/site.p12", string(store))
	write(t, root, "/srv/tomcat/conf/server.xml", xml)
	return root
}

func TestTomcatPortsOpensKeystore(t *testing.T) {
	for name, xml := range map[string]string{
		"certificate": `<Connector port="7443" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="conf/site.p12" certificateKeystorePassword="changeit"/></SSLHostConfig></Connector>`,
		"key only":    `<Connector port="7443" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="/srv/tomcat/conf/site.p12" certificateKeystorePassword="wrong" certificateKeyPassword="changeit"/></SSLHostConfig></Connector>`,
		"older form":  `<Connector port="7443" SSLEnabled="true" keystoreFile="file:/srv/tomcat/conf/site.p12" keystorePass="changeit"/>`,
	} {
		got := describe(TomcatPorts(tomcatBase(t, xml), "/srv/tomcat"))
		if want := []string{"7443: shop.example.com blog.example.com"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestTomcatPortsKeystoreStaysClosed(t *testing.T) {
	// A wrong password, none, or one given as a property: the port is known,
	// the names are not.
	for _, password := range []string{`certificateKeystorePassword="nope"`, ``, `certificateKeystorePassword="${keystore.pass}"`} {
		xml := `<Connector port="7443" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="conf/site.p12" ` + password + `/></SSLHostConfig></Connector>`
		got := describe(TomcatPorts(tomcatBase(t, xml), "/srv/tomcat"))
		if !reflect.DeepEqual(got, []string{"7443: "}) {
			t.Errorf("%q: got %q", password, got)
		}
	}
}

func FuzzTomcatPorts(f *testing.F) {
	f.Add([]byte(`<Connector port="8443" SSLEnabled="true"><SSLHostConfig hostName="a"/></Connector>`))
	f.Add([]byte(`<Connector port="1" SSLEnabled="true"><SSLHostConfig`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, port := range tomcatPorts("/nowhere", "/srv", data) {
			if port.Port <= 0 || port.Port >= 65536 || len(port.Names) > maxWebNames {
				t.Fatalf("bad result %+v", port)
			}
		}
	})
}
