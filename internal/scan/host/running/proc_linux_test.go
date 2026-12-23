package running

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// fakeProc makes a folder like /proc. A value is a file's text, or a link's
// target after "->".
func fakeProc(t *testing.T, files map[string]string) string {
	t.Helper()
	proc := t.TempDir()
	for path, text := range files {
		full := filepath.Join(proc, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, link := strings.CutPrefix(text, "->"); link {
			err = os.Symlink(target, full)
		} else {
			err = os.WriteFile(full, []byte(text), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return proc
}

const (
	netHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	netRest   = " 00000000:00000000 00:00000000 00000000     0        0 "
)

func mapped(paths ...string) string {
	lines := ""
	for _, path := range paths {
		lines += "7f0000000000-7f0000001000 r-xp 00000000 08:01 1   " + path + "\n"
	}
	return lines
}

// This machine's programs are told from those in containers, also in one made
// "from scratch", which has no /usr. As seen on AlmaLinux 10: a Go server in
// such a container, and Dovecot's anvil, which shuts itself in an empty folder.
func TestReadAll(t *testing.T) {
	own, scratch, debian, empty, app := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(own, "usr"), 0o755)
	os.Mkdir(filepath.Join(debian, "usr"), 0o755)
	os.WriteFile(filepath.Join(scratch, "srv"), nil, 0o755)
	proc := fakeProc(t, map[string]string{
		"net/tcp": netHeader +
			"   0: 00000000:01BB 00000000:0000 0A" + netRest + "501 1\n" +
			"   1: 00000000:1D13 00000000:0000 0A" + netRest + "502 1\n" +
			"   2: 0100007F:1F90 00000000:0000 0A" + netRest + "503 1\n" +
			"   3: 0A0200C0:0050 0A0200C0:9999 01" + netRest + "504 1\n" +
			"   4: 00000000:0016 00000000:0000 0A" + netRest + "505 1\n" + "   5: 00000000:ZZZZ 0 0A 0 0 0 0 0 506\n",
		"net/tcp6":                         netHeader + "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A" + netRest + "507 1\n",
		"net/udp":                          netHeader + "   0: 00000000:01F4 00000000:0000 07" + netRest + "601 1\n   1: 00000000:0202 00000000:0000 07" + netRest + "602 1\n   2: 00000000:0035 00000000:0000 07" + netRest + "603 1\n",
		"sys/net/ipv4/ip_local_port_range": "32768 60999",

		"10/exe": "->/usr/sbin/nginx (deleted)", "10/root": "->" + own, "10/fd/9": "->socket:[507]", "10/fd/7": "->socket:[501]", "10/fd/8": "->socket:[503]", "10/fd/1": "->/dev/null", "10/fd/3": "->socket:[601]",
		"10/maps": mapped("/usr/sbin/nginx (deleted)", "/usr/lib/libssl.so.3", "/usr/lib/libssl.so.3") + "7f00-7f01 rw-p 0 0 0\n",
		"11/exe":  "->/usr/libexec/dovecot/anvil", "11/root": "->" + empty, "11/maps": mapped("/usr/libexec/dovecot/anvil"),
		"12/exe": "->/srv", "12/root": "->" + scratch, "12/maps": mapped("/srv"),
		"13/exe": "->/usr/bin/x", "13/root": "->" + debian, "13/maps": mapped("/usr/bin/x"),
		"14/root": "->" + own, // a kernel thread: no program
		"15/exe":  "->/usr/bin/clavesight", "15/root": "->" + own, "15/maps": mapped("/usr/bin/clavesight"),
		"16/exe": "->/usr/bin/unreadable", "16/root": "->" + own,
		"17/exe": "->/opt/jdk/bin/java", "17/root": "->" + own, "17/cwd": "->" + app, "17/maps": mapped("/opt/jdk/bin/java"), "17/cmdline": "java\x00-jar\x00app.jar\x00",
		"18/root":  "->" + debian, // ended, or a kernel thread of a container
		"self/exe": "->/usr/bin/clavesight",
	})
	settings := []StartSetting{{Name: "jar", Arguments: true, UsedBy: func(p processreport.Program) bool { return p.Java },
		Value: func(start processreport.Start) string { return strings.Join(start.Arguments, " ") }}}
	result, err := readAll(proc, own, 15, settings)
	if err != nil {
		t.Fatal(err)
	}
	programs := map[string]Process{}
	names := []string{}
	for _, process := range result.Processes {
		programs[process.Program] = process
		names = append(names, process.Program)
	}
	if !slices.Equal(names, []string{"/usr/sbin/nginx", "/usr/libexec/dovecot/anvil", "/opt/jdk/bin/java"}) || result.Containers != 2 || result.Hidden != 1 {
		t.Fatalf("programs %v, %d in containers, %d hidden", names, result.Containers, result.Hidden)
	}
	nginx := programs["/usr/sbin/nginx"]
	if !slices.Equal(nginx.Files, []string{"/usr/lib/libssl.so.3"}) || !slices.Equal(nginx.Replaced, []string{"/usr/sbin/nginx"}) ||
		!slices.Equal(nginx.Ports, []int{443}) || nginx.Addresses[443] != "127.0.0.1" || !slices.Equal(nginx.UDPPorts, []int{500}) {
		t.Errorf("nginx: %+v", nginx)
	}
	java := programs["/opt/jdk/bin/java"]
	if java.JavaPath != filepath.Join(app, "app.jar") || java.JavaName == "" || java.Settings["jar"] != "java -jar app.jar" {
		t.Errorf("java: %+v", java)
	}
	if len(result.Unread) != 1 || !slices.Equal(result.Unread[0].Ports, []int{22, 7443}) || !slices.Equal(result.Unread[0].UDPPorts, []int{53, 514}) {
		t.Errorf("ports of no program read: %+v", result.Unread)
	}
	if _, err := readAll(filepath.Join(proc, "gone"), own, 1, nil); err == nil {
		t.Error("no /proc: no error")
	}
	// Without a /usr of our own, nothing is called a container.
	if result, _ := readAll(proc, empty, 15, nil); result.Containers != 0 || len(result.Processes) != 5 {
		t.Errorf("without /usr: %d in containers, %d programs", result.Containers, len(result.Processes))
	}
}

// Loopback and other addresses as /proc/net writes them.
func TestProcAddresses(t *testing.T) {
	for text, want := range map[string]struct {
		address  string
		loopback bool
	}{
		"0100007F": {"127.0.0.1", true}, "3500007F": {"127.0.0.53", true}, "0A0200C0": {"192.0.2.10", false}, "7F0200C0": {"192.0.2.127", false},
		"00000000000000000000000001000000": {"::1", true}, "00000000000000000000000000000000": {"::", false},
		"0000000000000000FFFF00000100007F": {"127.0.0.1", true}, "0000000000000000FFFF00000A0200C0": {"192.0.2.10", false},
		"B80D012000000000000000000000007F": {"2001:db8::7f00:0", false}, "zz": {"<nil>", false}, "00": {"<nil>", false},
	} {
		if got := procAddress(text).String(); got != want.address || isLoopback(text) != want.loopback {
			t.Errorf("%s: %s, loopback %v", text, got, isLoopback(text))
		}
	}
}

// The address to connect to does not depend on the order sockets are read in.
func TestNoteAddressOrder(t *testing.T) {
	for _, test := range []struct{ listens, want string }{
		{"0.0.0.0 ::", "127.0.0.1"}, {"192.0.2.9 192.0.2.10", "192.0.2.10"}, {"2001:db8::1 192.0.2.9", "192.0.2.9"},
		{"2001:db8::2 2001:db8::1", "2001:db8::1"}, {"192.0.2.9 bad", "192.0.2.9"},
	} {
		listens := strings.Fields(test.listens)
		for range 2 {
			var addresses map[int]string
			for _, address := range listens {
				addresses = noteAddress(addresses, 443, procParse(address))
			}
			if addresses[443] != test.want {
				t.Errorf("%v: %s, want %s", listens, addresses[443], test.want)
			}
			slices.Reverse(listens)
		}
	}
}

// Java's own options are those before the class or jar.
func TestJavaOptions(t *testing.T) {
	for command, want := range map[string]string{
		"java -Xmx1g -Da=b -jar app.jar -Dnot=java": "-Xmx1g -Da=b", "java -cp a.jar -Da=b Main -Dnot=java": "-Da=b", "java --module-path mods -Da=b -m m/Main -Dn=j": "-Da=b",
		"java -Da=b --module m/Main -Dn=j": "-Da=b", "java -Da=b --module=m/Main -Dn=j": "-Da=b", "java @options -Da=b Main": "-Da=b", "java": "", "": "",
	} {
		if got := strings.Join(JavaOptions(strings.Fields(command)), " "); got != want {
			t.Errorf("%s: %q, want %q", command, got, want)
		}
	}
}
