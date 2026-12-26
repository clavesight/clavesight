package hostscan

import (
	"archive/zip"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// A service listening on this machine is connected to, and what it accepted
// recorded; a port where nothing answers says why.
func TestProbeServices(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)

	// A port with nothing listening.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().(*net.TCPAddr).Port
	closed.Close()

	processes := &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/nginx", Ports: []int{port, gone}},
	}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, t.TempDir(), processes)

	if report.ServiceCheck == nil || len(report.ServiceCheck.Services) != 2 {
		t.Fatalf("got %+v (problems %q), want two services", report.ServiceCheck, report.Problems)
	}
	for _, service := range report.ServiceCheck.Services {
		switch {
		case service.Port == port && (service.TLS == nil || len(service.TLS.KeyExchange.TLS13Groups) == 0):
			t.Errorf("the TLS server: %+v", service)
		case service.Port == gone && (service.TLS != nil || service.NotChecked == ""):
			t.Errorf("the closed port: %+v", service)
		}
	}
}

// Something that greets as MySQL, such as a proxy in front of a database, is
// connected to once and not probed; the database server itself is.
func TestProbeServicesLeavesMySQLAlone(t *testing.T) {
	t.Parallel()
	var connections atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			// The start of a MariaDB greeting.
			_, _ = conn.Write([]byte("[\x00\x00\x00\n11.4.14-MariaDB\x00\x05\x00\x00\x00^76LXW.z\x00"))
			conn.Close()
		}
	}()
	service := servicereport.Service{Address: "127.0.0.1", Protocol: "tls", Programs: []string{"haproxy"}}
	service.Port = listener.Addr().(*net.TCPAddr).Port
	target := &subject.ProbeTarget{ReportService: service}
	probeService(target, "test-machine")
	service = target.ReportService
	if service.TLS != nil || !strings.Contains(service.NotChecked, "MySQL") {
		t.Errorf("got %+v, want it left alone", service)
	}
	if got := connections.Load(); got != 1 {
		t.Errorf("%d connections, want 1 (no second try)", got)
	}
}

// startTwoSites starts a TLS server where old.example.com accepts TLS 1.2
// only and every other name gets the default, and gives its port.
func startTwoSites(t *testing.T) (portText string, port int) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "old.example.com" {
				return nil, nil
			}
			// StartTLS has filled in the test certificate by now.
			old := server.TLS.Clone()
			old.GetConfigForClient, old.MaxVersion = nil, tls.VersionTLS12
			return old, nil
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, portText, _ = net.SplitHostPort(server.Listener.Addr().String())
	port, _ = strconv.Atoi(portText)
	return portText, port
}

// listenedTo counts the connections to a server that were closed without
// having sent it anything: those that only waited for a greeting.
type listenedTo struct {
	net.Listener
	silent atomic.Int32
}

func (l *listenedTo) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &listenedToConn{Conn: conn, by: l}, nil
}

type listenedToConn struct {
	net.Conn
	by     *listenedTo
	spoken atomic.Bool
	closed sync.Once
}

func (c *listenedToConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.spoken.Store(true)
	}
	return n, err
}

func (c *listenedToConn) Close() error {
	c.closed.Do(func() {
		if !c.spoken.Load() {
			c.by.silent.Add(1)
		}
	})
	return c.Conn.Close()
}

// Once a port has been scanned, asking it for another name does not listen
// for a greeting again. It does if the port could not be connected to.
func TestPortIsListenedToOnce(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	listener := &listenedTo{Listener: server.Listener}
	server.Listener = listener
	server.StartTLS()
	defer server.Close()

	service := &subject.ProbeTarget{}
	service.Address, service.Port, service.Protocol = "127.0.0.1", listener.Addr().(*net.TCPAddr).Port, "auto"
	for _, name := range []string{"one.example.com", "two.example.com", "three.example.com"} {
		if done, why := attempt(service, name); !done || service.TLS.ServerNameSent != name || service.Speaks != "tls" {
			t.Fatalf("%s: done %v (%s), speaks %q", name, done, why, service.Speaks)
		}
	}
	// The server counts a connection when it sees it close, which can be after
	// the scan has moved on (Windows).
	for end := time.Now().Add(10 * time.Second); listener.silent.Load() == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if got := listener.silent.Load(); got != 1 {
		t.Errorf("listened for a greeting %d times, want once", got)
	}

	closed := &subject.ProbeTarget{}
	closed.Address, closed.Port, closed.Protocol = "127.0.0.1", 1, "auto"
	if done, _ := attempt(closed, ""); done || closed.Speaks != "" {
		t.Errorf("a closed port: done %v, speaks %q", done, closed.Speaks)
	}
}

// probeSites runs the service probe with a web server configuration written
// at file under a temporary root, and gives the one service found.
func probeWithConfig(t *testing.T, file, config string, port int) servicereport.Service {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, file), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	processes := &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/nginx", Ports: []int{port}},
	}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	if len(report.ServiceCheck.Services) != 1 {
		t.Fatalf("got %+v", report.ServiceCheck)
	}
	return report.ServiceCheck.Services[0]
}

// A web server with several sites is connected to once for each name its
// configuration gives, and only the answers that differ from the default's
// are kept. Names that cannot be sent are said to have been skipped.
func TestProbeServicesBySiteName(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	config := "events { }\nhttp {\n"
	for _, name := range []string{"new.example.com", "old.example.com", "*.wild.example.com"} {
		config += "server {\n  listen " + portText + " ssl;\n  server_name " + name + ";\n}\n"
	}
	config += "}\n"
	service := probeWithConfig(t, "etc/nginx/nginx.conf", config, port)
	if service.TLS == nil || len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Fatalf("want only old.example.com to differ, got %+v", service.Sites)
	}
	if len(service.NamesSkipped) != 1 || !strings.Contains(service.NamesSkipped[0], "wildcard") {
		t.Errorf("skipped: %q", service.NamesSkipped)
	}
}

// The same for Apache's virtual hosts.
func TestProbeServicesBySiteNameApache(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	config := "<VirtualHost *:" + portText + ">\n  SSLEngine on\n  ServerName new.example.com\n  ServerAlias old.example.com\n</VirtualHost>\n"
	service := probeWithConfig(t, "etc/apache2/apache2.conf", config, port)
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Fatalf("want only old.example.com to differ, got %+v", service.Sites)
	}
}

// The names in the certificates a service uses are tried too, for a proxy
// whose configuration is not read: here there is no configuration at all.
func TestProbeServicesBySiteNameFromCertificates(t *testing.T) {
	t.Parallel()
	_, port := startTwoSites(t)
	processes := &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/haproxy", Ports: []int{port}},
	}}
	report := &hostreport.Report{
		Machine: hostreport.Machine{HostName: "test-machine"},
		Certificates: []certreport.MachineCertificate{{
			DNSNames: []string{"New.example.com", "old.example.com", "*.example.com", "test-machine"},
			UsedBy: []certreport.Service{
				{Service: "HAProxy", Use: hostreport.UseListening, Ports: []int{port}},
				{Service: "HAProxy", Use: hostreport.UseNotSeen, Ports: []int{port + 1}},
			},
		}},
	}
	probeServices(report, t.TempDir(), processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Fatalf("want only old.example.com to differ, got %+v", service.Sites)
	}
	if len(service.NamesSkipped) != 1 || !strings.Contains(service.NamesSkipped[0], "wildcard") {
		t.Errorf("skipped: %q", service.NamesSkipped)
	}
}

// A Windows binding made for one host name is tried even when the
// certificate (a wildcard one, say) does not list it.
func TestProbeServicesByBindingHost(t *testing.T) {
	t.Parallel()
	_, port := startTwoSites(t)
	// Windows' own listener is only connected to on well-known ports, which a
	// test cannot bind, so a program stands in for it.
	processes := &processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/nginx", Ports: []int{port}}}}
	report := &hostreport.Report{
		Machine: hostreport.Machine{HostName: "test-machine"},
		Certificates: []certreport.MachineCertificate{{
			DNSNames: []string{"*.example.com"},
			UsedBy: []certreport.Service{
				{Service: "IIS (HTTP.sys)", Host: "old.example.com", Use: hostreport.UseListening, Ports: []int{port}},
			},
		}},
	}
	probeServices(report, t.TempDir(), processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Fatalf("want old.example.com to differ, got %+v (%+v)", service.Sites, service)
	}
}

// A server that turns away any name it does not have a site for (IIS with
// only SNI bindings) is seen through the names from the certificates: the
// first that is answered stands for the port, and the next is compared.
func TestProbeServicesRefusingDefault(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			switch hello.ServerName {
			case "a.example.com":
				return nil, nil
			case "b.example.com":
				other := server.TLS.Clone()
				other.GetConfigForClient, other.MaxVersion = nil, tls.VersionTLS12
				return other, nil
			}
			return nil, errors.New("no site for this name")
		},
	}
	server.StartTLS()
	defer server.Close()
	_, portText, _ := net.SplitHostPort(server.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	processes := &processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/nginx", Ports: []int{port}}}}
	report := &hostreport.Report{
		Machine: hostreport.Machine{HostName: "test-machine"},
		Certificates: []certreport.MachineCertificate{{
			DNSNames: []string{"gone.example.com", "a.example.com", "b.example.com"},
			UsedBy:   []certreport.Service{{Service: "nginx", Use: hostreport.UseListening, Ports: []int{port}}},
		}},
	}
	probeServices(report, t.TempDir(), processes)
	service := report.ServiceCheck.Services[0]
	if service.TLS == nil || service.NotChecked != "" || service.TLS.ServerNameSent != "a.example.com" {
		t.Fatalf("the first name should stand for the port: %+v", service)
	}
	if len(service.Sites) != 1 || service.Sites[0].Name != "b.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	// The name tried before one was answered is said, not dropped.
	if len(service.NamesSkipped) != 1 || !strings.HasPrefix(service.NamesSkipped[0], "no answer for gone.example.com: ") {
		t.Errorf("skipped: %q", service.NamesSkipped)
	}

	// With no names to try, the refusal is what is reported.
	report.Certificates = nil
	probeServices(report, t.TempDir(), processes)
	if service := report.ServiceCheck.Services[0]; service.TLS != nil || service.NotChecked == "" {
		t.Errorf("without names: %+v", service)
	}
}

// A name that could not be tried is said so, not left out as if it answered
// like the default.
func TestProbeServicesSaysWhichNamesFailed(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == "bad.example.com" {
				return nil, errors.New("no site for this name")
			}
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()
	_, portText, _ := net.SplitHostPort(server.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)

	processes := &processreport.Result{Processes: []processreport.Process{{Program: "/usr/sbin/nginx", Ports: []int{port}}}}
	report := &hostreport.Report{
		Machine: hostreport.Machine{HostName: "test-machine"},
		Certificates: []certreport.MachineCertificate{{
			DNSNames: []string{"bad.example.com"},
			UsedBy:   []certreport.Service{{Service: "nginx", Use: hostreport.UseListening, Ports: []int{port}}},
		}},
	}
	probeServices(report, t.TempDir(), processes)
	service := report.ServiceCheck.Services[0]
	if len(service.NamesSkipped) != 1 || !strings.Contains(service.NamesSkipped[0], "no answer for bad.example.com") {
		t.Errorf("skipped: %q", service.NamesSkipped)
	}
}

// Traefik is asked for the sites in the labels of Docker's containers. Another web server on
// the machine is not: the labels are not for it.
func TestProbeServicesTraefikLabels(t *testing.T) {
	t.Parallel()
	_, port := startTwoSites(t)
	root := t.TempDir()
	file := filepath.Join(root, "var/lib/docker/containers/c1/config.v2.json")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	labels := "{\"State\":{\"Running\":true},\"Config\":{\"Labels\":{\"traefik.http.routers.old.rule\":\"Host(`old.example.com`)\"}}}"
	if err := os.WriteFile(file, []byte(labels), 0o600); err != nil {
		t.Fatal(err)
	}
	for program, want := range map[string]int{"/usr/local/bin/traefik": 1, "/usr/sbin/nginx": 0} {
		report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
		probeServices(report, root, &processreport.Result{Processes: []processreport.Process{{Program: program, Ports: []int{port}}}})
		service := report.ServiceCheck.Services[0]
		if service.TLS == nil || len(service.Sites) != want || want == 1 && service.Sites[0].Name != "old.example.com" {
			t.Errorf("%s: sites %+v", program, service.Sites)
		}
	}
}

// A Tomcat is connected to on its TLS port, with the site names its
// server.xml gives, found from the folder on its command line.
func TestProbeServicesTomcat(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "srv/tomcat/conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := `<Server><Service><Connector port="` + portText + `" SSLEnabled="true">
  <SSLHostConfig hostName="new.example.com"/><SSLHostConfig hostName="old.example.com"/>
</Connector></Service></Server>`
	if err := os.WriteFile(filepath.Join(root, "srv/tomcat/conf/server.xml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "Tomcat", Home: "/srv/tomcat",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if service.Application != "Tomcat" || service.TLS == nil {
		t.Fatalf("not probed: %+v", service)
	}
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
}

// A Jetty is connected to on the TLS port its settings give, with the names
// in its keystore, which is opened with the password in the same settings.
// testdata/jetty.p12 (password "changeit") holds new.example.com and
// old.example.com.
func TestProbeServicesJettyKeystore(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	store, err := os.ReadFile("testdata/jetty.p12")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/jetty/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/jetty/start.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "srv/jetty/etc/keystore.p12"), store, 0o600); err != nil {
		t.Fatal(err)
	}
	ini := "--module=ssl\njetty.ssl.port=" + portText + "\njetty.sslContext.keyStorePassword=changeit\n"
	if err := os.WriteFile(filepath.Join(root, "srv/jetty/start.d/ssl.ini"), []byte(ini), 0o644); err != nil {
		t.Fatal(err)
	}
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "Jetty", Home: "/srv/jetty",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	// The password is not kept anywhere in the report.
	if text, _ := json.Marshal(report); strings.Contains(string(text), "changeit") {
		t.Error("the keystore password is in the report")
	}
}

// A WildFly is connected to on the HTTPS port in its standalone.xml, with
// the names in the keystore that file names, opened with the password in it.
func TestProbeServicesWildFlyKeystore(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	store, err := os.ReadFile("testdata/jetty.p12") // new.example.com and old.example.com, "changeit"
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(root, "opt/wildfly/standalone/configuration")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	config := `<server><subsystem><tls>
  <key-stores><key-store name="KS"><credential-reference clear-text="changeit"/>
    <file path="app.keystore" relative-to="jboss.server.config.dir"/></key-store></key-stores>
  <key-managers><key-manager name="KM" key-store="KS"/></key-managers>
  <server-ssl-contexts><server-ssl-context name="SSC" key-manager="KM"/></server-ssl-contexts></tls>
  <server name="default-server"><https-listener name="https" socket-binding="https" ssl-context="SSC"/></server></subsystem>
  <socket-binding-group name="s"><socket-binding name="https" port="` + portText + `"/></socket-binding-group></server>`
	for name, data := range map[string][]byte{"app.keystore": store, "standalone.xml": []byte(config)} {
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "WildFly", Home: "/opt/wildfly/standalone",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	if text, _ := json.Marshal(report); strings.Contains(string(text), "changeit") {
		t.Error("the keystore password is in the report")
	}
}

// A Spring Boot program is connected to on the port its settings give, with
// the names in its keystore, which sits in the jar next to its properties.
func TestProbeServicesSpringBootKeystore(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	store, err := os.ReadFile("testdata/jetty.p12") // new.example.com and old.example.com, "changeit"
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/app"), 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(root, "srv/app/app.jar"))
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for name, data := range map[string][]byte{
		"BOOT-INF/classes/keystore.p12": store,
		"BOOT-INF/classes/application.properties": []byte("server.port=" + portText +
			"\nserver.ssl.key-store=classpath:keystore.p12\nserver.ssl.key-store-password=changeit\n"),
	} {
		w, _ := archive.Create(name)
		w.Write(data)
	}
	archive.Close()
	file.Close()
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "Spring Boot", Home: "/srv/app/app.jar",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	if text, _ := json.Marshal(report); strings.Contains(string(text), "changeit") {
		t.Error("the keystore password is in the report")
	}
}

func TestProbeServicesQuarkusKeystore(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	store, err := os.ReadFile("testdata/jetty.p12") // new.example.com and old.example.com, "changeit"
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/q/app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "srv/q/store.p12"), store, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string]map[string]string{
		"srv/q/quarkus-run.jar": nil,
		"srv/q/app/app.jar": {"application.properties": "quarkus.http.ssl-port=" + portText +
			"\nquarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\nquarkus.http.ssl.certificate.key-store-password=changeit\n"},
	} {
		file, err := os.Create(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		archive := zip.NewWriter(file)
		for entry, text := range files {
			w, _ := archive.Create(entry)
			w.Write([]byte(text))
		}
		archive.Close()
		file.Close()
	}
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "Quarkus", Home: "/srv/q/quarkus-run.jar",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	if text, _ := json.Marshal(report); strings.Contains(string(text), "changeit") {
		t.Error("the keystore password is in the report")
	}
}

func TestProbeServicesTomcatKeystore(t *testing.T) {
	t.Parallel()
	portText, port := startTwoSites(t)
	root := t.TempDir()
	store, err := os.ReadFile("testdata/jetty.p12")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "srv/tomcat/conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "srv/tomcat/conf/site.p12"), store, 0o600); err != nil {
		t.Fatal(err)
	}
	xml := `<Server><Service><Connector port="` + portText + `" SSLEnabled="true"><SSLHostConfig>` +
		`<Certificate certificateKeystoreFile="conf/site.p12" certificateKeystorePassword="changeit"/></SSLHostConfig></Connector></Service></Server>`
	if err := os.WriteFile(filepath.Join(root, "srv/tomcat/conf/server.xml"), []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	processes := &processreport.Result{Processes: []processreport.Process{{
		Program: "/usr/lib/jvm/bin/java", Ports: []int{port}, Application: "Tomcat", Home: "/srv/tomcat",
	}}}
	report := &hostreport.Report{Machine: hostreport.Machine{HostName: "test-machine"}}
	probeServices(report, root, processes)
	service := report.ServiceCheck.Services[0]
	if len(service.Sites) != 1 || service.Sites[0].Name != "old.example.com" {
		t.Errorf("sites: %+v", service.Sites)
	}
	if text, _ := json.Marshal(report); strings.Contains(string(text), "changeit") {
		t.Error("the keystore password is in the report")
	}
}
