package serviceconf

// Server certificates in PEM files, which every kind of Java server can use in
// place of a keystore, and Java's properties files.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

// pemFor makes a certificate for the names given, as PEM.
func pemFor(t *testing.T, names ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true} // as "openssl req -x509" marks its own
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The first certificate of a file is the server's own; those after it are the
// CAs that signed it, whose names are not sites.
func TestPEMCertificates(t *testing.T) {
	chain := pemFor(t, "pem.test", "two.test") + pemFor(t, "ca.test")
	const names = "pem.test two.test"
	inYAML := strings.ReplaceAll(strings.TrimSpace(chain), "\n", `\n`)

	spring := func(settings string) []WebPort {
		root := springJar(t, map[string][]byte{"in.pem": []byte(chain)})
		write(t, root, "/srv/app/site.pem", chain)
		write(t, root, "/srv/app/application.properties", settings)
		return SpringBootPorts(root, "/srv/app/app.jar")
	}
	quarkus := func(settings, keycloak string) []WebPort {
		root := t.TempDir()
		write(t, root, "/srv/q/site.pem", chain)
		write(t, root, "/srv/q/b.pem", pemFor(t, "b.test"))
		zipAt(t, root, "/srv/q/app/quarkus-run.jar", map[string]string{"application.properties": settings})
		if keycloak != "" {
			write(t, root, "/srv/q/conf/keycloak.conf", keycloak)
		}
		return QuarkusPorts(root, "/srv/q/app/quarkus-run.jar")
	}
	tomcat := func(connector string) []WebPort {
		root := tomcatBase(t, connector)
		write(t, root, "/srv/tomcat/conf/site.pem", chain)
		return TomcatPorts(root, "/srv/tomcat")
	}
	for name, c := range map[string]struct {
		got  []WebPort
		want []string
	}{
		"Spring Boot":              {spring("server.ssl.certificate=file:site.pem\nserver.ssl.certificate-private-key=site.key\n"), []string{"8080: " + names}},
		"Spring Boot, in the jar":  {spring("server.ssl.certificate=classpath:in.pem\n"), []string{"8080: " + names}},
		"Spring Boot, not there":   {spring("server.ssl.certificate=none.pem\n"), []string{"8080: "}},
		"Spring Boot, a bundle":    {spring("server.ssl.bundle=my-web\nspring.ssl.bundle.pem.my-web.keystore.certificate=site.pem\n"), []string{"8080: " + names}},
		"Spring Boot, the text":    {spring("server.ssl.bundle=w\nspring.ssl.bundle.pem.w.keystore.certificate=" + inYAML + "\n"), []string{"8080: " + names}},
		"Quarkus":                  {quarkus("quarkus.http.ssl.certificate.files=site.pem, /srv/q/b.pem\n", ""), []string{"8443: " + names + " b.test"}},
		"Quarkus, one file":        {quarkus("quarkus.http.ssl.certificate.file=site.pem\n", ""), []string{"8443: " + names}},
		"Quarkus, TLS registry":    {quarkus("quarkus.tls.key-store.pem.a.cert=b.pem\nquarkus.tls.key-store.pem.a.key=b.key\nquarkus.tls.other.key-store.pem.a.cert=site.pem\n", ""), []string{"8443: b.test"}},
		"Quarkus, a named one":     {quarkus("quarkus.http.tls-configuration-name=web\nquarkus.tls.web.key-store.pem.a.cert=site.pem\nquarkus.tls.key-store.pem.a.cert=b.pem\n", ""), []string{"8443: " + names}},
		"Quarkus, in the program":  {quarkus("quarkus.http.ssl.certificate.files=classpath:site.pem\n", ""), []string{"8443: "}},
		"Keycloak":                 {quarkus("", "https-port=9443\nhttps-certificate-file=/srv/q/site.pem\nhttps-certificate-key-file=/srv/q/site.key\n"), []string{"9443: " + names}},
		"Tomcat":                   {tomcat(`<Connector port="8443" SSLEnabled="true"><SSLHostConfig><Certificate certificateFile="conf/site.pem"/></SSLHostConfig></Connector>`), []string{"8443: " + names}},
		"Tomcat, on SSLHostConfig": {tomcat(`<Connector port="8443" SSLEnabled="true"><SSLHostConfig hostName="a.test" certificateFile="${catalina.base}/conf/site.pem"/></Connector>`), []string{"8443: a.test " + names}},
		"Tomcat, the older way":    {tomcat(`<Connector port="8443" SSLEnabled="true" SSLCertificateFile="conf/site.pem"/>`), []string{"8443: " + names}},
		"Tomcat, unknown folder":   {tomcat(`<Connector port="8443" SSLEnabled="true" SSLCertificateFile="${x}/site.pem"/>`), []string{"8443: "}},
	} {
		if got := describe(c.got); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Tomcat adds the Server's portOffset to the port of each Connector.
func TestTomcatPortOffset(t *testing.T) {
	root := tomcatBase(t, `<Server port="8005" portOffset="100"><Service><Connector port="8443" SSLEnabled="true"/><Connector port="65500" SSLEnabled="true"/></Service></Server>`)
	if got := describe(TomcatPorts(root, "/srv/tomcat")); !reflect.DeepEqual(got, []string{"8543: "}) {
		t.Errorf("got %q", got)
	}
}

func TestJettySettingsForms(t *testing.T) {
	for name, c := range map[string]struct{ ini, want string }{
		"a default":           {"jetty.ssl.port?=7443\n", "7443: "},
		"a default, set":      {"jetty.ssl.port=1\njetty.ssl.port?=2\n", "1: "},
		"set after a default": {"jetty.ssl.port ?= 2\njetty.ssl.port=1\n", "1: "},
		"the base folder":     {"--module=ssl\njetty.sslContext.keyStorePath=${jetty.base}/etc/keystore.p12\njetty.sslContext.keyStorePassword=changeit\n", "8443:" + javaNames},
	} {
		if got := describe(JettyPorts(jettyBase(t, c.ini), "/srv/jetty")); !reflect.DeepEqual(got, []string{c.want}) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestWildFlyBindingsAndNames(t *testing.T) {
	const store = `<key-store name="k"><credential-reference clear-text="changeit"/><file path="%"/></key-store>
		<key-manager name="m" key-store="k"/><server-ssl-context name="c" key-manager="m"/>`
	const sni = `<server-ssl-sni-context name="s" default-ssl-context="c"><sni-mapping host="one\.test" ssl-context="c"/><sni-mapping host=".*\.two\.test" ssl-context="c"/></server-ssl-sni-context>`
	server := func(file, context, binding string) []WebPort {
		return WildFlyPorts(wildflyServer(t, `<s>`+strings.Replace(store, "%", file, 1)+sni+`<https-listener socket-binding="b" ssl-context="`+context+`"/>
			<socket-binding-group port-offset="100"><socket-binding name="b" `+binding+`/></socket-binding-group></s>`), "/opt/wildfly")
	}
	const file = "${jboss.server.config.dir}/application.keystore"
	for name, c := range map[string]struct {
		got  []WebPort
		want string
	}{
		"the offset":           {server(file, "c", `port="8443"`), "8543:" + javaNames},
		"a fixed port":         {server(file, "c", `port="8443" fixed-port="true"`), "8443:" + javaNames},
		"not fixed":            {server(file, "c", `port="8443" fixed-port="false"`), "8543:" + javaNames},
		"contexts by name":     {server(file, "s", `port="8443"`), "8543:" + javaNames + " one.test | skipped: a name that is a regular expression"},
		"an unknown folder":    {server("${other.dir}/application.keystore", "c", `port="8443"`), "8543: "},
		"an unknown path":      {server("${other}", "c", `port="8443"`), "8543: "},
		"a default for a path": {server("${other:/opt/wildfly/standalone/configuration/application.keystore}", "c", `port="8443"`), "8543:" + javaNames},
	} {
		if got := describe(c.got); !reflect.DeepEqual(got, []string{c.want}) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The rules are java.util.Properties'.
func TestProperties(t *testing.T) {
	settings := map[string]string{}
	readSettings(settings, "a.properties", strings.Join([]string{
		"a=1", "  b : 2", "c 3", "d\t=\t4", "e", "f==5", // the name ends at the first separator
		`g=one\`, "    two \\", "  # three", // carried on, where "#" starts no comment
		`h=a\\`, "i=6", // two are one, and carry nothing on
		`j=C\:\\x\=\#`, `k\=k=7`, `l=\u00e9\t|\n\r\f\q\u00g1`, `m=x\u12`,
		"# n=1", "! o=1", "",
	}, "\r\n")+"\n"+`p=\`)
	want := map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "", "f": "=5", "g": "onetwo # three", "h": `a\`, "i": "6",
		"j": `C:\x=#`, "k=k": "7", "l": "é\t|\n\r\fqu00g1", "m": "xu12", "p": ""}
	if !reflect.DeepEqual(settings, want) {
		t.Errorf("got  %q\nwant %q", settings, want)
	}
	// In YAML, a quote of the other kind belongs to the value.
	settings = map[string]string{}
	readSettings(settings, "a.yml", "a: \"it's'\"\nb: x'\n")
	if !reflect.DeepEqual(settings, map[string]string{"a": "it's'", "b": "x'"}) {
		t.Errorf("YAML: %q", settings)
	}
}

func FuzzProperties(f *testing.F) {
	f.Add("a=b\\\n c\\u12")
	f.Fuzz(func(t *testing.T, text string) {
		for _, line := range propertyLines(text) {
			splitProperty(line)
		}
	})
}

// Files that a crt-list names, for the certificates in use.
func TestCertListFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/l", "# note\n/a.pem [alpn h2] a.test !b.test\n\nb.pem # c.pem\n")
	if got := CertListFiles(root, "/l"); !reflect.DeepEqual(got, []string{"/a.pem", "b.pem"}) {
		t.Errorf("got %q", got)
	}
	if got := certListNames(root, "/l"); !reflect.DeepEqual(got, []string{"a.test"}) {
		t.Errorf("names %q", got)
	}
	if len(CertListFiles(root, "l"))+len(CertListFiles(root, "/none")) != 0 {
		t.Error("a list that cannot be read gave files")
	}
}
