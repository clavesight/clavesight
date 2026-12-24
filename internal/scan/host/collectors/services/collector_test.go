package services

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

func TestTargets(t *testing.T) {
	processes := processreport.Result{
		Processes: []processreport.Process{
			{Program: "/usr/sbin/sshd", Ports: []int{22, 2222}},
			{Program: "/usr/sbin/nginx", Ports: []int{80, 443, 8081}, Addresses: map[int]string{443: "::1"}},
			{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: "192.0.2.1"}},
			{Program: "/usr/libexec/postfix/master", Ports: []int{25, 10025}},
			{Program: "/opt/thing/master", Ports: []int{9000}},
			{Program: "/usr/bin/postgres", Ports: []int{5433}},
		},
		KernelPorts: []int{445},
	}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		line := strings.Join(s.Programs, "+") + " " + s.Address + " " + s.Protocol + s.NotChecked
		got = append(got, line)
		if s.Port == 443 && line != "nginx 192.0.2.1 tls" {
			t.Errorf("port 443: %q", line)
		}
	}
	want := []string{
		"master 127.0.0.1 smtp",
		"nginx 127.0.0.1 " + plainHTTP,
		"nginx 192.0.2.1 tls",
		"System 127.0.0.1 " + notRecognised,
		"postgres 127.0.0.1 postgres",
		"nginx 127.0.0.1 auto",
		"master 127.0.0.1 " + notRecognised,
		"master 127.0.0.1 auto",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// Windows lets nobody read a protected process, and only an administrator
// read most others: their ports are still listed, and judged by the port
// number and the program's name.
func TestTargetsUnreadProcesses(t *testing.T) {
	processes := processreport.Result{Unread: []processreport.Process{
		{Program: "svchost.exe", Ports: []int{3389}},
		{Program: "wininit.exe", Ports: []int{49665}},
	}}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		got = append(got, strings.Join(s.Programs, "+")+" "+s.Protocol+s.NotChecked)
	}
	want := []string{"svchost.exe rdp", "wininit.exe " + notRecognised}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// MySQL's port is left alone when the program is not known.
func TestTargetsUnknownProgram(t *testing.T) {
	processes := processreport.Result{Unread: []processreport.Process{{
		Program: processreport.UnknownProgram, Ports: []int{443, 3306, 8443, 9999},
		Addresses: map[int]string{3306: "192.0.2.1"},
	}}}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		got = append(got, s.Protocol+s.NotChecked)
	}
	want := []string{"tls", mayBeBanned, "tls", notRecognised}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// What listens on MySQL's port may pass connections on to a server that
// blocks this machine for them, so only the server itself is connected to.
func TestTargetsMySQLPort(t *testing.T) {
	for program, want := range map[string]string{
		"/usr/sbin/docker-proxy":     mayBeBanned,
		"/usr/sbin/haproxy":          mayBeBanned,
		processreport.UnknownProgram: mayBeBanned,
		"/usr/sbin/mariadbd":         "",
		"/usr/sbin/mysqld":           "",
	} {
		targets := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{{Program: program, Ports: []int{3306}}}})
		if len(targets) != 1 || targets[0].NotChecked != want {
			t.Errorf("%s: got %+v, want %q", program, targets, want)
		}
	}
}

// A database that would block the machine's own address is left alone.
func TestDatabaseOnOneAddress(t *testing.T) {
	targets := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/mariadbd", Ports: []int{3306}, Addresses: map[int]string{3306: "192.0.2.5"}},
		{Program: "/usr/sbin/mysqld", Ports: []int{3307}, Addresses: map[int]string{3307: "127.0.0.1"}},
	}})
	if len(targets) != 2 || targets[0].NotChecked != wouldBeBanned || targets[1].NotChecked != "" {
		t.Errorf("got %+v", targets)
	}
	// Only the server itself on loopback is exempt from the greeting check.
	if targets[0].IsMySQLServer || !targets[1].IsMySQLServer {
		t.Errorf("IsMySQLServer: got %v and %v, want false and true", targets[0].IsMySQLServer, targets[1].IsMySQLServer)
	}
}

// A Java program told to be a web server is connected to on any of its
// ports; any other Java program is left alone.
func TestTargetsJavaApplication(t *testing.T) {
	processes := processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/lib/jvm/java-17/bin/java", Ports: []int{8444}, Addresses: map[int]string{8444: "127.0.0.1"}, Application: "Tomcat", Home: "/srv/tomcat"},
		{Program: "/usr/lib/jvm/java-17/bin/java", Ports: []int{9092}, Addresses: map[int]string{9092: "127.0.0.1"}},
	}}
	got := Collector{}.Targets(processes)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Port != 8444 || got[0].NotChecked != "" || got[0].Protocol != protocolAuto || got[0].Application != "Tomcat" || got[0].Home != "/srv/tomcat" {
		t.Errorf("Tomcat: %+v", got[0])
	}
	if got[1].Port != 9092 || got[1].NotChecked == "" {
		t.Errorf("another Java program: %+v", got[1])
	}
}

// Of a port's addresses, one that is known beats none, IPv4 beats IPv6, and
// then the lower is taken, whichever order they are seen in.
func TestAddressChosen(t *testing.T) {
	inOrder := []string{"10.0.0.1", "10.0.0.2", "127.0.0.1", "2001:db8::1", "::1", ""}
	for i, first := range inOrder {
		for j, second := range inOrder {
			processes := processreport.Result{Processes: []processreport.Process{
				{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: first}},
				{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: second}},
			}}
			want := inOrder[min(i, j)]
			if want == "" {
				want = "127.0.0.1"
			}
			got := Collector{}.Targets(processes)
			if len(got) != 1 || got[0].Address != want || len(got[0].Programs) != 1 {
				t.Errorf("%q then %q: got %+v, want %q", first, second, got, want)
			}
		}
	}
}

func TestSeveralProgramsOnOnePort(t *testing.T) {
	got := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/unknown", Ports: []int{8081, 2222}, Application: "Jetty", Home: "/opt/jetty"},
		{Program: "/usr/sbin/nginx", Ports: []int{8081}},
		{Program: "/usr/sbin/sshd-session", Ports: []int{2222}},
		{Program: "/usr/sbin/exim4", Ports: []int{22}}, // the port is SSH's, whoever has it
		{Program: "/usr/sbin/MARIADBD.EXE", Ports: []int{3307, 3308}, Addresses: map[int]string{3307: "::1", 3308: "192.0.2.1"}},
	}})
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	// Programs are in name order, with what is known of the Java server kept.
	if web := got[2]; !slices.Equal(web.Programs, []string{"nginx", "unknown"}) || web.Application != "Jetty" || web.Home != "/opt/jetty" || web.Protocol != "auto" || web.IsMySQLServer {
		t.Errorf("got %+v", web)
	}
	if own := got[0]; !own.IsMySQLServer || own.NotChecked != "" || own.Protocol != "auto" {
		t.Errorf("a database on loopback: %+v", own)
	}
	if open := got[1]; open.IsMySQLServer || open.NotChecked != wouldBeBanned {
		t.Errorf("a database on one address: %+v", open)
	}
}
