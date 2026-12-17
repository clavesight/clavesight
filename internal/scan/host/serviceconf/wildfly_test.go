package serviceconf

import (
	"fmt"
	"os"
	"reflect"
	"testing"
)

// wildflyServer sets up a WildFly base folder with a standalone.xml and the
// keystores the tests use: application.keystore (PKCS #12, password
// "changeit", shop.example.com and blog.example.com) and jks.keystore (JKS,
// jks.example.com).
func wildflyServer(t *testing.T, config string) string {
	t.Helper()
	root := t.TempDir()
	for name, from := range map[string]string{"application.keystore": "../certread/testdata/java-aes.p12", "jks.keystore": "testdata/wildfly.jks"} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		write(t, root, "/opt/wildfly/standalone/configuration/"+name, string(data))
	}
	write(t, root, "/opt/wildfly/standalone/configuration/standalone.xml", config)
	return root
}

const wildflyElytron = `<?xml version="1.0"?>
<server xmlns="urn:jboss:domain:20.0">
  <profile>
    <subsystem xmlns="urn:wildfly:elytron:18.0">
      <tls>
        <key-stores>
          <key-store name="applicationKS">
            <credential-reference clear-text="%s"/>
            <implementation type="PKCS12"/>
            <file path="application.keystore" relative-to="jboss.server.config.dir"/>
          </key-store>
        </key-stores>
        <key-managers><key-manager name="applicationKM" key-store="applicationKS"/></key-managers>
        <server-ssl-contexts>
          <server-ssl-context name="applicationSSC" key-manager="applicationKM"/>
        </server-ssl-contexts>
      </tls>
    </subsystem>
    <subsystem xmlns="urn:jboss:domain:undertow:14.0">
      <server name="default-server">
        <http-listener name="default" socket-binding="http"/>
        <https-listener name="https" socket-binding="https" ssl-context="applicationSSC"/>
      </server>
    </subsystem>
  </profile>
  <socket-binding-group name="standard-sockets" default-interface="public" port-offset="${jboss.socket.binding.port-offset:100}">
    <socket-binding name="http" port="${jboss.http.port:8080}"/>
    <socket-binding name="https" port="${jboss.https.port:8443}"/>
  </socket-binding-group>
</server>`

func TestWildFlyPorts(t *testing.T) {
	for name, home := range map[string]string{"base folder": "/opt/wildfly/standalone", "installation": "/opt/wildfly"} {
		root := wildflyServer(t, fmt.Sprintf(wildflyElytron, "changeit"))
		got := describe(WildFlyPorts(root, home))
		if want := []string{"8543: shop.example.com blog.example.com"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestWildFlyWithoutAReadablePassword(t *testing.T) {
	for _, password := range []string{"MASK-abc;12345678;10", "wrong", ""} {
		root := wildflyServer(t, fmt.Sprintf(wildflyElytron, password))
		if got := describe(WildFlyPorts(root, "/opt/wildfly")); !reflect.DeepEqual(got, []string{"8543: "}) {
			t.Errorf("password %q: got %q", password, got)
		}
	}
}

func TestWildFlyLegacyRealmWithJKS(t *testing.T) {
	// A JKS keystore's certificates need no password.
	config := `<server><management><security-realms>
  <security-realm name="ApplicationRealm"><server-identities><ssl>
    <keystore path="jks.keystore" relative-to="jboss.server.config.dir" keystore-password="unknown"/>
  </ssl></server-identities></security-realm></security-realms></management>
  <subsystem><server name="default-server">
    <https-listener name="https" socket-binding="https" security-realm="ApplicationRealm"/>
  </server></subsystem>
  <socket-binding-group name="s"><socket-binding name="https" port="${jboss.https.port:8443}"/></socket-binding-group></server>`
	root := wildflyServer(t, config)
	if got := describe(WildFlyPorts(root, "/opt/wildfly")); !reflect.DeepEqual(got, []string{"8443: jks.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestWildFlyNothingToRead(t *testing.T) {
	root := wildflyServer(t, `<server><socket-binding-group name="s"><socket-binding name="http" port="8080"/></socket-binding-group></server>`)
	if WildFlyPorts(root, "/opt/wildfly") != nil && len(WildFlyPorts(root, "/opt/wildfly")) != 0 {
		t.Error("a server with no HTTPS listener gave a port")
	}
	if WildFlyPorts(root, "/nowhere") != nil || WildFlyPorts(root, "") != nil {
		t.Error("a missing folder gave ports")
	}
	// Faulty text gives what was read before the fault, and no panic.
	WildFlyPorts(wildflyServer(t, "<server><https-listener name="), "/opt/wildfly")
}

func FuzzWildFlyPorts(f *testing.F) {
	f.Add([]byte(wildflyElytron))
	f.Fuzz(func(t *testing.T, data []byte) {
		wildFlyPorts(t.TempDir(), "/opt/wildfly/standalone", data)
	})
}
