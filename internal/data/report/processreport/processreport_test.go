package processreport

import "testing"

func TestCalled(t *testing.T) {
	for want, p := range map[string]Process{
		"nginx": {Program: "/usr/sbin/nginx"}, "Apache Kafka": {Program: "/usr/bin/java", JavaName: "Apache Kafka"},
	} {
		if got := p.Called(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestUses(t *testing.T) {
	program := Program{Files: []string{"/usr/lib/libssl.so.3", `C:\App\LibCrypto-3.dll`, "libz.so"}}
	for prefix, want := range map[string]bool{"libssl": true, "libcrypto": true, "libz": true, "lib": true, "usr": false, "app": false, "crypto": false} {
		if got := program.Uses(prefix); got != want {
			t.Errorf("%s: %v", prefix, got)
		}
	}
	if (Program{}).Uses("") {
		t.Error("a program with no files uses one")
	}
}

func TestFullName(t *testing.T) {
	for _, test := range []struct{ folder, name, want string }{
		{"/srv", "my.cnf", "/srv/my.cnf"},
		{"/srv", "../etc/my.cnf", "/etc/my.cnf"},
		{"/srv", "/etc/my.cnf", "/etc/my.cnf"},
		{"/srv", "", ""},
		{"", "my.cnf", "my.cnf"},
		{"C:/app", `D:\my.cnf`, `D:\my.cnf`},
	} {
		if got := (Start{Folder: test.folder}).FullName(test.name); got != test.want {
			t.Errorf("%q in %q: %q, want %q", test.name, test.folder, got, test.want)
		}
	}
}

func TestAbsolute(t *testing.T) {
	for name, want := range map[string]bool{
		"/etc": true, `\\host\share`: true, `C:\app`: true, "c:/app": true, `A:\`: true, "Z:/": true, `z:\`: true, `a:\`: true,
		"": false, "app": false, "C:": false, "C:app": false, `\app`: false, `1:\app`: false, `[:\app`: false, `{:\app`: false,
		`@:\x`: false, "`:\\x": false, "ab/c": false, `CC\app`: false,
	} {
		if got := Absolute(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}
