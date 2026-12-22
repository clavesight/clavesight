package running

import (
	"os"
	"runtime"
	"slices"
	"testing"
)

func TestParseFreeBSD(t *testing.T) {
	programs := "  PID COMM  OSREL PATH\n    0 kernel 1501000 -\n 12 sshd 1501000 /usr/sbin/sshd\n 13 other 1501000 /bin/other\n 14 gone 1501000 /bin/gone\n"
	result := parseFreeBSD(programs,
		"  PID START END PRT RES PRES REF SHD FLAG TP PATH\n 12 0x1 0x2 r-x 1 1 1 0 CN--- vn /lib/libcrypto.so.35\n 12 0x2 0x3 rw- 1 1 1 0 CN--- vn /data\n",
		" 12 sshd 1501000 /usr/sbin/sshd\n 13 other 1501000 /bin/other\n",
		"USER COMMAND PID FD PROTO LOCAL FOREIGN\nroot sshd 12 6 tcp6 *:22 *:*\nroot sshd 12 7 tcp4 127.0.0.1:6010 *:*\nroot sshd 12 8 tcp6 [::1]:6011 *:*\n", "", 99)
	if result.Hidden != 1 || len(result.Processes) != 1 {
		t.Fatalf("%+v", result)
	}
	p := result.Processes[0]
	if !slices.Equal(p.Files, []string{"/lib/libcrypto.so.35"}) || !slices.Equal(p.Ports, []int{22}) {
		t.Errorf("%+v", p)
	}
	// sshd listens on every IPv6 address, so it is reached on loopback.
	if p.Addresses[22] != "::1" {
		t.Errorf("addresses %v", p.Addresses)
	}
}

// TestReadFindsParent reads the real machine: the program running this
// test ("go test") must be among what is found.
func TestReadFindsParent(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("not read on this system without more rights")
	}
	result, err := Read(testSettings)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Processes) == 0 {
		t.Fatalf("no processes found (pid %d): %+v", os.Getpid(), result)
	}
}

// sockstat shows every user's sockets, so a port is listed even when
// procstat does not show the program's files.
func TestParseFreeBSDUnreadProcess(t *testing.T) {
	result := parseFreeBSD("  PID COMM  OSREL PATH\n 20 httpd 1501000 -\n", "", "",
		"USER COMMAND PID FD PROTO LOCAL FOREIGN\nwww httpd 20 3 tcp4 *:443 *:*\nroot own 99 3 tcp4 *:80 *:*\n", "", 99)
	if len(result.Unread) != 1 || result.Unread[0].Program != "httpd" || !slices.Equal(result.Unread[0].Ports, []int{443}) {
		t.Errorf("got %+v", result.Unread)
	}
}

// A UDP server is a socket connected to nothing, outside the ephemeral
// range, not on loopback.
func TestParseFreeBSDUDP(t *testing.T) {
	programs := "  PID COMM  OSREL PATH\n 30 charon 1501000 /usr/local/libexec/ipsec/charon\n 31 ntpd 1501000 /usr/sbin/ntpd\n"
	mappings := " 30 0x1 0x2 r-x 1 1 1 0 CN--- vn /lib/libcrypto.so.35\n 31 0x1 0x2 r-x 1 1 1 0 CN--- vn /lib/libc.so.7\n"
	datagrams := "USER COMMAND PID FD PROTO LOCAL FOREIGN\n" +
		"root charon 30 5 udp4 *:500 *:*\n" +
		"root charon 30 6 udp6 *:4500 *:*\n" +
		"root charon 30 7 udp4 192.0.2.1:50123 *:*\n" + // ephemeral: sending
		"root ntpd 31 4 udp4 192.0.2.1:123 192.0.2.9:123\n" + // connected
		"root ntpd 31 5 udp4 127.0.0.1:123 *:*\n" + // loopback
		"root named 40 6 udp4 *:53 *:*\n" // its files cannot be read
	result := parseFreeBSD(programs, mappings, "", "", datagrams, 99)
	if len(result.Processes) != 2 || !slices.Equal(result.Processes[0].UDPPorts, []int{500, 4500}) || result.Processes[1].UDPPorts != nil {
		t.Errorf("processes %+v", result.Processes)
	}
	if len(result.Unread) != 1 || result.Unread[0].Program != "named" || !slices.Equal(result.Unread[0].UDPPorts, []int{53}) {
		t.Errorf("unread %+v", result.Unread)
	}
}

func TestFreeBSDRecognisesJavaServers(t *testing.T) {
	programs := "  PID COMM OSREL PATH\n 10 java 1501000 /usr/local/openjdk21/bin/java\n 11 java 1501000 /usr/local/openjdk21/bin/java\n 12 java 1501000 /usr/local/openjdk21/bin/java\n"
	mappings := " 10 0x1 0x2 r-x 1 1 1 0 CN-- vn /usr/local/openjdk21/lib/libjvm.so\n" +
		" 11 0x1 0x2 r-x 1 1 1 0 CN-- vn /usr/local/openjdk21/lib/libjvm.so\n" +
		" 12 0x1 0x2 r-x 1 1 1 0 CN-- vn /usr/local/openjdk21/lib/libjvm.so\n"
	sockets := "USER COMMAND PID FD PROTO LOCAL FOREIGN\nwww java 10 5 tcp4 *:8443 *:*\nwww java 11 5 tcp4 *:7445 *:*\nwww java 12 5 tcp4 *:9000 *:*\n"
	arguments := "  PID COMM ARGS\n" +
		" 10 java java -Dcatalina.base=/usr/local/apache-tomcat-10 -Dpassword=hunter2 org.apache.catalina.startup.Bootstrap start\n" +
		" 11 java java -jar /srv/app.jar --server.port=7445\n" +
		" 12 java java -jar /srv/kafka.jar\n"
	jar := func(file string) []string {
		if file == "/srv/app.jar" {
			return []string{"org.springframework.boot.loader.launch.JarLauncher"}
		}
		return nil
	}
	got := map[int]Process{}
	for _, p := range parseFreeBSDWithArguments(programs, mappings, programs, sockets, "", arguments, jar, nil, 1).Processes {
		got[p.Ports[0]] = p
	}
	if p := got[8443]; p.Application != "Tomcat" || p.Home != "/usr/local/apache-tomcat-10" {
		t.Errorf("tomcat: %+v", p)
	}
	if p := got[7445]; p.Application != "Spring Boot" {
		t.Errorf("spring boot: %+v", p)
	}
	if p := got[9000]; p.Application != "" {
		t.Errorf("unknown java: %+v", p)
	}
}
