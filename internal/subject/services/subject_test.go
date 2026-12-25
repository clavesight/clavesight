package services

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
)

// accepting is a TLS result with TLS 1.3 and one key exchange group.
func accepting(group string, primitives ...string) *tlsreport.Report {
	return &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: []tlsreport.GroupReport{{Name: group, Primitives: primitives}}},
	}
}

// A service that is not ready says whether the library it uses is why.
func TestCause(t *testing.T) {
	library := func(path, answer string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: "TLS", What: "lib " + path, Path: path, PostQuantum: answer}
	}
	off := library("/off", "")
	off.NotReadyBySettings("why")
	parts := []hostreport.PQPart{library("/new", hostreport.ReadyYes), library("/old", hostreport.ReadyNo), off}
	for _, test := range []struct {
		name  string
		files []string // the libraries the program has loaded
		want  string
	}{
		{"setting", []string{"/new"}, "not the library (lib /new can do ML-KEM)"},
		{"library", []string{"/old"}, "Cause: the library (lib /old cannot"},
		{"library's settings", []string{"/off"}, "Cause: the library's settings (lib /off does not offer"},
		{"both", []string{"/new", "/old"}, "not all of them"},
		{"none", nil, "was not identified"},
	} {
		report := &hostreport.Report{
			ReadinessFacts: &hostreport.ReadinessFacts{},
			ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
				{Port: 443, Programs: []string{"web"}, TLS: accepting("x25519", "X25519")},
				{Port: 444, Programs: []string{"web"}, NotChecked: "no answer"},
			}},
		}
		for _, file := range test.files {
			report.ReadinessFacts.Files = append(report.ReadinessFacts.Files, hostreport.FileUse{Path: file, Programs: []string{"web"}})
		}
		got := Subject{}.Conclude(report, parts)
		if len(got) != 1 || got[0].PostQuantum != hostreport.ReadyNo || !strings.Contains(got[0].Why, test.want) {
			t.Errorf("%s: got %+v, want a reason with %q", test.name, got, test.want)
		}
	}
}

// A Java server's answer rests on the Java installation, not on the NSS
// library that Java has loaded for its PKCS #11 support.
func TestCauseOfJavaServer(t *testing.T) {
	parts := []hostreport.PQPart{
		{Protocol: "TLS", Name: "NSS", What: "NSS 3.124", Path: "/lib/libnss.so", PostQuantum: hostreport.ReadyYes},
		{Protocol: "TLS", Name: javareport.NameJava, What: "Java 21.0.13", Path: "/jvm", PostQuantum: hostreport.ReadyNo, Why: "X25519MLKEM768 is not in this Java's TLS code"},
	}
	report := &hostreport.Report{
		ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{
			{Path: "/lib/libnss.so", Programs: []string{"java"}}, {Path: "/jvm", Programs: []string{"java"}}}},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 8443, Programs: []string{"java"}, Application: "Jetty", TLS: accepting("x25519", "X25519")},
			{Port: 9443, Programs: []string{"java"}, TLS: accepting("x25519", "X25519")}, // not recognised
		}},
	}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Why, "Cause: the Java installation (Java 21.0.13): X25519MLKEM768 is not in") {
		t.Errorf("recognised: %+v", got[0])
	}
	if !strings.Contains(got[1].Why, "not all of them") {
		t.Errorf("not recognised, both libraries count: %+v", got[1])
	}
}

// On Windows, a service with no library of its own uses SChannel.
func TestCauseOnWindows(t *testing.T) {
	report := &hostreport.Report{Machine: hostreport.Machine{OS: "windows"},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 443, Programs: []string{"System"}, TLS: accepting("x25519", "X25519")},
		}}}
	parts := []hostreport.PQPart{{Protocol: "TLS", Name: windowsreport.NameSChannel, What: "Windows SChannel (build 29706)", PostQuantum: hostreport.ReadyYes}}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 1 || !strings.Contains(got[0].Why, "Windows SChannel (build 29706) can do ML-KEM") {
		t.Errorf("got %+v", got)
	}
}

// Postfix's listening program is "master", though its layout gives the folder
// too.
func TestSettingLinesProgramInFolder(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{
		{Service: "HAProxy", Programs: []string{"postfix/master"}, File: "/etc/x", Line: 3, Name: "bind curves", Value: "prime256v1"},
	}}
	got := settingLines(report, servicereport.Service{Programs: []string{"master"}})
	if !strings.Contains(got, "`bind curves` at /etc/x line 3") {
		t.Errorf("got %q", got)
	}
}

// A site that answered differently is a part of its own, named for the site;
// a port without other sites gives the one part it always did.
// A service's cause names the settings of its own port, and those whose port is not known.
func TestSettingLinesPort(t *testing.T) {
	setting := func(line int, ports ...int) servicereport.Setting {
		return servicereport.Setting{Service: servicereport.Nginx, Programs: []string{"nginx"}, File: "/f", Line: line,
			Name: "ssl_ecdh_curve", Value: "P-256", Ports: ports}
	}
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}}
	for name, test := range map[string]struct {
		settings  []servicereport.Setting
		has, less string
	}{
		"its own port":   {[]servicereport.Setting{setting(1, 443, 8443), setting(2, 8444)}, ": `ssl_ecdh_curve` at /f line 1", "line 2"},
		"one not known":  {[]servicereport.Setting{setting(1, 443), setting(3)}, " (some may belong to its other ports): `ssl_ecdh_curve` at /f line 1", "line 2"},
		"all for others": {[]servicereport.Setting{setting(2, 8444)}, "", "line"},
	} {
		got := settingLines(&hostreport.Report{ServiceSettings: test.settings}, service)
		if !strings.HasPrefix(got, test.has) || strings.Contains(got, test.less) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestConcludeSites(t *testing.T) {
	plain := &tlsreport.Report{}
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}, TLS: plain}
	report := &hostreport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{service}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 1 || strings.Contains(got[0].What, " for ") {
		t.Fatalf("a port with one answer: %+v", got)
	}

	service.Sites = []servicereport.SiteResult{{Name: "old.example.com", TLS: &tlsreport.Report{}}}
	report.ServiceCheck.Services = []servicereport.Service{service}
	got = Subject{}.Conclude(report, nil)
	if len(got) != 2 || got[1].What != "service on port 443 (nginx) for old.example.com" {
		t.Fatalf("a port with another site: %+v", got)
	}
}

// A service in a container is named for it, and its cause is not worked out
// from the machine's libraries.
func TestConcludeContainer(t *testing.T) {
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}, Container: "Podman container web", TLS: &tlsreport.Report{}}
	report := &hostreport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{service}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 1 || got[0].What != "service on port 443 (nginx) in Podman container web" {
		t.Fatalf("%+v", got)
	}
	if got[0].PostQuantum == hostreport.ReadyNo && !strings.Contains(got[0].Why, "in a container") {
		t.Errorf("cause: %q", got[0].Why)
	}
}

// A Traefik in Kubernetes that refuses ML-KEM can be told to by a resource of the
// cluster, so the reader is told where to look, unless a file it uses says why.
func TestConcludeTraefikInKubernetes(t *testing.T) {
	const pod = "Kubernetes pod kube-system/traefik-1 (container d24b2833eb14)"
	for name, test := range map[string]struct {
		program, container string
		setting            string // the container of a setting that rules ML-KEM out
		hint, cause        bool
	}{
		"in Kubernetes":              {"traefik", pod, "", true, false},
		"a setting was found":        {"traefik", pod, pod, false, true},
		"another container's":        {"traefik", pod, "Docker container web", true, false},
		"the machine's own Traefik":  {"traefik", "", pod, false, false},
		"in Docker":                  {"traefik", "Docker container web", "", false, false},
		"another program in the pod": {"nginx", pod, "", false, false},
	} {
		report := &hostreport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 8443, Programs: []string{test.program}, Container: test.container, TLS: accepting("X25519")}}}}
		if test.setting != "" {
			report.ServiceSettings = []servicereport.Setting{{Service: "Traefik", Programs: []string{"traefik"}, File: "/tls.yml", Line: 4,
				Name: "curvePreferences", Value: "X25519", Container: test.setting}}
		}
		got := Subject{}.Conclude(report, nil)
		if len(got) != 1 || got[0].PostQuantum != hostreport.ReadyNo {
			t.Fatalf("%s: %+v", name, got)
		}
		if hint := strings.Contains(got[0].Why, "kubectl get tlsoptions.traefik.io -A -o yaml"); hint != test.hint {
			t.Errorf("%s: %q", name, got[0].Why)
		}
		if cause := strings.Contains(got[0].Why, "/tls.yml line 4"); cause != test.cause {
			t.Errorf("%s: %q", name, got[0].Why)
		}
	}
}

// A service that is ready has nothing to explain, in a container or not.
func TestNoCauseWhenReady(t *testing.T) {
	report := &hostreport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
		{Port: 443, Programs: []string{"nginx"}, TLS: accepting("X25519MLKEM768", "X25519", "ML-KEM-768")},
		{Port: 444, Programs: []string{"nginx"}, Container: "web", TLS: accepting("X25519MLKEM768", "X25519", "ML-KEM-768")},
	}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, part := range got {
		if part.PostQuantum != hostreport.ReadyYes || strings.Contains(part.Why, "Cause") {
			t.Errorf("%s: %s (%s), want ready with no cause", part.What, part.PostQuantum, part.Why)
		}
	}
}

// On Windows, a program that has loaded a library of its own is not blamed on
// SChannel.
func TestOwnLibraryOnWindows(t *testing.T) {
	report := &hostreport.Report{Machine: hostreport.Machine{OS: "windows"},
		ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: `C:\web\libssl.dll`, Programs: []string{"httpd.exe"}}}},
		ServiceCheck:   &servicereport.Check{Services: []servicereport.Service{{Port: 443, Programs: []string{"httpd.exe"}, TLS: accepting("x25519", "X25519")}}}}
	parts := []hostreport.PQPart{
		{Protocol: "TLS", Name: windowsreport.NameSChannel, What: "Windows SChannel", PostQuantum: hostreport.ReadyYes},
		{Protocol: "TLS", Name: "OpenSSL", What: "OpenSSL 3.0.2", Path: `C:\web\libssl.dll`, PostQuantum: hostreport.ReadyNo}}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 1 || !strings.Contains(got[0].Why, "Cause: the library (OpenSSL 3.0.2 cannot") {
		t.Errorf("got %+v", got)
	}
}

// TestTitleOfJavaServer: the kind of Java server is named with the program.
func TestTitleOfJavaServer(t *testing.T) {
	tomcat := servicereport.Service{Port: 8444, Programs: []string{"java"}, Application: "Tomcat"}
	if got := title(entry{service: tomcat}); got != "service on port 8444 (java: Tomcat)" {
		t.Errorf("title %q", got)
	}
}
