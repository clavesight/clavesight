package hostscan

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A service listening on this machine is connected to, and what it accepted
// recorded; a port where nothing answers says why.
func TestProbeServices(t *testing.T) {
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
	probeServices(report, processes, policy.Default(list.All()))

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
	service := hostreport.Service{Address: "127.0.0.1", Protocol: "tls", Programs: []string{"haproxy"}}
	service.Port = listener.Addr().(*net.TCPAddr).Port
	probeService(&service, "test-machine", policy.Default(list.All()))
	if service.TLS != nil || !strings.Contains(service.NotChecked, "MySQL") {
		t.Errorf("got %+v, want it left alone", service)
	}
	if got := connections.Load(); got != 1 {
		t.Errorf("%d connections, want 1 (no second try)", got)
	}
}
