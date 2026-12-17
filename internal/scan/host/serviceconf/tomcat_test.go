package serviceconf

import (
	"reflect"
	"testing"
)

func TestTomcatPorts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/srv/tomcat/conf/server.xml", `<?xml version="1.0"?>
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

func FuzzTomcatPorts(f *testing.F) {
	f.Add([]byte(`<Connector port="8443" SSLEnabled="true"><SSLHostConfig hostName="a"/></Connector>`))
	f.Add([]byte(`<Connector port="1" SSLEnabled="true"><SSLHostConfig`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, port := range tomcatPorts(data) {
			if port.Port <= 0 || port.Port >= 65536 || len(port.Names) > maxWebNames {
				t.Fatalf("bad result %+v", port)
			}
		}
	})
}
