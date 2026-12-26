package serviceconf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	proftpdUnit = "[Service]\nEnvironment = PROFTPD_OPTIONS=\nEnvironmentFile = -/etc/sysconfig/proftpd\nEnvironmentFile=-/etc/default/proftpd\nExecStart = /usr/sbin/proftpd $PROFTPD_OPTIONS\n"
	httpdUnit   = "[Service]\nEnvironment=LANG=C\nExecStart=/usr/sbin/httpd $OPTIONS -DFOREGROUND\n"
	units       = "/usr/lib/systemd/system/"
	booted      = "/run/systemd/system/x" // its folder is what counts
)

// keptWords gives the settings "Kept..." that count, for files by name.
func keptWords(t testing.TB, layout Layout, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	words := []string{}
	for _, config := range layout.Open(root) {
		for _, line := range config.InOrder() {
			if line.Word[0] == 'k' {
				words = append(words, line.Word)
			}
		}
	}
	return words
}

// Which parts count, as the real servers have it (each was tried with "-t" and a word that they
// do not know, 2026-12-25). They are started with no name but FOREGROUND.
func TestConditions(t *testing.T) {
	kept, none := []string{"kept"}, []string{}
	type part struct {
		text string
		want []string
	}
	both := map[string]part{
		"off":                 {"<IfDefine X>\nKept a\n</IfDefine>\n", none},
		"defined":             {"Define X\n<IfDefine X>\nKept a\n</IfDefine>\n", kept},
		"defined after":       {"<IfDefine X>\nKept a\n</IfDefine>\nDefine X\n", none},
		"with a value":        {"Define X SURVIVE_RESTART\n<IfDefine X>\nKept a\n</IfDefine>\n", kept},
		"the second word":     {"Define X Y\n<IfDefine Y>\nKept a\n</IfDefine>\n", none},
		"not":                 {"<IfDefine !X>\nKept a\n</IfDefine>\n", kept},
		"not, defined":        {"Define X\n<IfDefine !X>\nKept a\n</IfDefine>\n", none},
		"other capitals":      {"Define x\n<IfDefine X>\nKept a\n</IfDefine>\n", none},
		"tag in capitals":     {"DEFINE X\n<IFDEFINE X>\nKept a\n</IFDEFINE>\n", kept},
		"quotes":              {"Define \"X\"\n<IfDefine \"X\">\nKept a\n</IfDefine>\n", kept},
		"spaces":              {"Define X\n<IfDefine  X >\nKept a\n</IfDefine>\n", kept},
		"one in another":      {"<IfDefine X>\n<IfDefine Y>\n</IfDefine>\nKept1 a\n</IfDefine>\nKept a\n", kept},
		"defined where off":   {"<IfDefine X>\nDefine Y\n</IfDefine>\n<IfDefine Y>\nKept a\n</IfDefine>\n", none},
		"defined in a host":   {"<VirtualHost 127.0.0.2>\nDefine Y\n</VirtualHost>\n<IfDefine Y>\nKept a\n</IfDefine>\n", kept},
		"defined in a file":   {"Include /etc/other.conf\n<IfDefine Z>\nKept a\n</IfDefine>\n", kept},
		"a file where off":    {"<IfDefine X>\nInclude /etc/other.conf\n</IfDefine>\n<IfDefine Z>\nKept a\n</IfDefine>\n", none},
		"a module":            {"<IfModule mod_tls.c>\nKept a\n</IfModule>\n", kept},
		"a module may define": {"<IfModule mod_x.c>\nDefine X\n</IfModule>\n<IfDefine X>\nKept a\n</IfDefine>\n<IfDefine !X>\nKept a\n</IfDefine>\n", []string{"kept", "kept"}},
		"a module, off":       {"<IfDefine X>\n<IfModule mod_tls.c>\nKept a\n</IfModule>\nKept a\n</IfDefine>\n", none},
		"closes nothing":      {"</IfDefine>\n<IfDefine X>\n</IfModule>\nKept1 a\n</IfDefine>\nKept a\n", kept},
		"no name":             {"<IfDefine>\nKept a\n</IfDefine>\n", kept},
	}
	apache := map[string]part{
		"taken back":            {"Define X\nUnDefine X\n<IfDefine X>\nKept a\n</IfDefine>\n", none},
		"an option taken back":  {"UnDefine FOREGROUND\n<IfDefine FOREGROUND>\nKept a\n</IfDefine>\n", none},
		"the unit's own":        {"<IfDefine FOREGROUND>\nKept a\n</IfDefine>\n<IfDefine !FOREGROUND>\nKept1 a\n</IfDefine>\n", kept},
		"may be taken back":     {"Define X\n<IfFile /x>\nUnDefine X\n</IfFile>\n<IfDefine X>\nKept a\n</IfDefine>\n<IfDefine !X>\nKept a\n</IfDefine>\n", []string{"kept", "kept"}},
		"a macro may define":    {"<Macro M>\nDefine X\n</Macro>\n<IfDefine X>\nKept a\n</IfDefine>\n", kept},
		"a variable":            {"Define W X\n<IfDefine ${W}>\nKept a\n</IfDefine>\n", kept},
		"defines a variable":    {"Define ${W}\n<IfDefine X>\nKept a\n</IfDefine>\n<IfDefine !X>\nKept a\n</IfDefine>\n", []string{"kept", "kept"}},
		"takes back a variable": {"Define X\nUnDefine ${W}\n<IfDefine !X>\nKept a\n</IfDefine>\n", kept},
	}
	try := func(name string, layout Layout, main string, test part) {
		got := keptWords(t, layout, map[string]string{main: test.text, "/etc/other.conf": "Define Z\n", booted: "",
			units + "proftpd.service": proftpdUnit, units + "httpd.service": httpdUnit})
		if !slices.Equal(got, test.want) {
			t.Errorf("%s, %s: %q, want %q", layout.Name, name, got, test.want)
		}
	}
	for name, test := range both {
		try(name, ProFTPD, "/etc/proftpd.conf", test)
		try(name, Apache, "/etc/httpd/conf/httpd.conf", test)
	}
	for name, test := range apache {
		try(name, Apache, "/etc/httpd/conf/httpd.conf", test)
	}
}

// The blocks around a part that is switched off stay as they are: what comes after it is in the
// same virtual host, and what comes after that in none.
func TestConditionsKeepBlocks(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{booted: "", units + "httpd.service": httpdUnit, "/etc/httpd/conf/httpd.conf": "<VirtualHost *:443>\n<IfDefine X>\n<Directory /x>\n</Directory>\nKept a\n</IfDefine>\nInside a\n<IfDefine !X>\nInside a\n</IfDefine>\n</VirtualHost>\nOutside a\n"} {
		os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755)
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inside, outside := 0, 0
	for _, line := range Apache.Open(root)[0].InOrder() {
		switch {
		case line.Word == "kept":
			t.Error("a part that is off counts")
		case line.Word == "inside" && line.Block.Enclosing("virtualhost") != nil:
			inside++
		case line.Word == "outside" && line.Block == nil:
			outside++
		}
	}
	if inside != 2 || outside != 1 {
		t.Errorf("%d lines in the host and %d after it", inside, outside)
	}
}

// How the service is started, and when nobody knows: the part counts then.
func TestConditionsFromStart(t *testing.T) {
	const red, debian, dropIn = "/etc/sysconfig/proftpd", "/etc/default/proftpd", "/etc/systemd/system/proftpd.service.d/a.conf"
	const envvars = "/etc/apache2/envvars"
	type files = map[string]string
	for name, test := range map[string]struct {
		layout Layout
		files  files
		want   bool
	}{
		"no options file":     {ProFTPD, nil, false},
		"none":                {ProFTPD, files{red: "# PROFTPD_OPTIONS=\"-DTLS\"\nPROFTPD_OPTIONS=\"\"\n"}, false},
		"this one":            {ProFTPD, files{red: "PROFTPD_OPTIONS=\"-DQOS -DTLS\"\n"}, true},
		"apart":               {ProFTPD, files{red: "PROFTPD_OPTIONS='-d 3 -D TLS'\n"}, true},
		"long":                {ProFTPD, files{red: "PROFTPD_OPTIONS=--define=TLS\n"}, true},
		"long and apart":      {ProFTPD, files{red: "PROFTPD_OPTIONS=\"--define TLS\"\n"}, true},
		"another":             {ProFTPD, files{red: "PROFTPD_OPTIONS=\"-DTLSX -D\"\n"}, false},
		"the last counts":     {ProFTPD, files{red: "PROFTPD_OPTIONS=-DTLS\nPROFTPD_OPTIONS=\n"}, false},
		"Debian's":            {ProFTPD, files{debian: "OPTIONS=\"-DTLS\"\n"}, true},
		"Debian's, none":      {ProFTPD, files{debian: "CONFIG_FILE=/etc/proftpd/proftpd.conf\nOPTIONS=\"\"\n"}, false},
		"worked out":          {ProFTPD, files{debian: "OPTIONS=\"$MORE\"\n"}, true},
		"too large":           {ProFTPD, files{debian: strings.Repeat("#", maxFile+1)}, true},
		"no systemd":          {ProFTPD, files{booted: "none"}, true},
		"no unit":             {ProFTPD, files{units + "proftpd.service": ""}, true},
		"options in the unit": {ProFTPD, files{units + "proftpd.service": "ExecStart=/usr/sbin/proftpd -DTLS\n"}, true},
		"set in the unit":     {ProFTPD, files{units + "proftpd.service": "Environment=A=-DTLS\nExecStart=/usr/sbin/proftpd $A\n"}, true},
		"started another way": {ProFTPD, files{dropIn: "[Service]\nExecStart=\nExecStart=/x\n"}, true},
		"other options":       {ProFTPD, files{dropIn: "[Service]\nEnvironment=PROFTPD_OPTIONS=-DTLS\n"}, true},
		"another limit":       {ProFTPD, files{dropIn: "[Service]\nLimitNOFILE=9999\n"}, false},
		"until the next boot": {ProFTPD, files{"/run/systemd/system/proftpd.service.d/a.conf": "[Service]\nExecStart=/x\n"}, true},
		"another unit":        {ProFTPD, files{"/etc/systemd/system/proftpd.service": proftpdUnit}, true},

		"Red Hat's Apache":              {Apache, files{units + "httpd.service": httpdUnit}, false},
		"an old file that nothing uses": {Apache, files{units + "httpd.service": httpdUnit, "/etc/sysconfig/httpd": "OPTIONS=-DTLS\n"}, false},
		"an older Red Hat's":            {Apache, files{units + "httpd.service": "EnvironmentFile=/etc/sysconfig/httpd\n" + httpdUnit, "/etc/sysconfig/httpd": "OPTIONS=-DTLS\n"}, true},
		"Debian's Apache":               {Apache, files{units + "apache2.service": "ExecStart=/usr/sbin/apachectl start\n", envvars: "#export APACHE_ARGUMENTS='-DTLS'\n"}, false},
		"Debian's Apache, on":           {Apache, files{units + "apache2.service": "ExecStart=/usr/sbin/apachectl start\n", envvars: "export APACHE_ARGUMENTS='-DTLS'\n"}, true},
		"Ubuntu's two names":            {Apache, files{units + "httpd.service": "ExecStart=/usr/sbin/apachectl start\n", units + "apache2.service": "ExecStart=/usr/sbin/apachectl start\n", envvars: "export APACHE_ARGUMENTS='-DTLS'\n"}, true},
		"changed under the other":       {Apache, files{units + "apache2.service": "ExecStart=/usr/sbin/apachectl start\n", envvars: "\n", "/etc/systemd/system/httpd.service.d/a.conf": "Environment=A=b\n"}, true},
		"no envvars":                    {Apache, files{units + "apache2.service": "ExecStart=/usr/sbin/apachectl start\n"}, true},
		"started twice":                 {ProFTPD, files{units + "proftpd.service": "ExecStart=/usr/sbin/proftpd\nExecStart=/usr/sbin/proftpd $A\n"}, true},
		"nothing started":               {ProFTPD, files{units + "proftpd.service": "[Service]\n"}, true},
		"SUSE's Apache":                 {Apache, files{units + "apache2.service": "ExecStart=/usr/sbin/start_apache2\n"}, true},
	} {
		text := "<IfDefine TLS>\nKept a\n</IfDefine>\n"
		all := files{booted: "", "/etc/proftpd.conf": text, "/etc/httpd/conf/httpd.conf": text, units + "proftpd.service": proftpdUnit}
		for path, text := range test.files {
			all[path] = text
		}
		if test.files[booted] != "" {
			delete(all, booted)
		}
		if unit, given := test.files[units+"proftpd.service"]; given && unit == "" {
			delete(all, units+"proftpd.service")
		}
		if got := len(keptWords(t, test.layout, all)) > 0; got != test.want {
			t.Errorf("%s: counts %v, want %v", name, got, test.want)
		}
	}
	// A copy that was built by hand is not what the distribution's unit starts.
	built := files{booted: "", units + "httpd.service": httpdUnit, "/usr/local/apache2/conf/httpd.conf": "<IfDefine TLS>\nKept a\n</IfDefine>\n"}
	if got := keptWords(t, Apache, built); len(got) != 1 {
		t.Errorf("one built by hand: %q", got)
	}
}

// Whatever a file holds, reading it ends, and a line that no condition is around counts.
func FuzzConditions(f *testing.F) {
	f.Add("<IfDefine X>\n<IfModule y>\n</IfDefine>\n")
	f.Add("Define X\n<IfDefine !X>\nInclude /etc/proftpd.conf\n")
	f.Add("<IfDefine \"!\">\n</IfDefine\n<IfDefine")
	f.Add("Define ${X}\nUnDefine X\n<Macro a>\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 4000 {
			return
		}
		text = "KeptFirst a\n" + text
		for _, layout := range []Layout{ProFTPD, Apache} {
			got := keptWords(t, layout, map[string]string{"/etc/proftpd.conf": text, "/etc/httpd/conf/httpd.conf": text, booted: "",
				units + "proftpd.service": proftpdUnit, units + "httpd.service": httpdUnit})
			if len(got) == 0 || got[0] != "keptfirst" {
				t.Errorf("%s: the first line is lost: %q", layout.Name, got)
			}
		}
	})
}

// FreeBSD's packages take their options from rc.conf.
func TestConditionsFromRcConf(t *testing.T) {
	const text = "<IfDefine X>\nKept a\n</IfDefine>\n<IfDefine NOHTTPACCEPT>\nKept b\n</IfDefine>\n<IfDefine !X>\nKept_not c\n</IfDefine>\n"
	const script, own = "/usr/local/etc/rc.d/", "/etc/rc.conf.d/apache24"
	type files = map[string]string
	for name, test := range map[string]struct {
		files files
		want  string // Apache's; ProFTPD has no NOHTTPACCEPT
	}{
		"no options":          {files{"/etc/rc.conf": "apache24_enable=YES\n"}, "kept kept_not"},
		"defined":             {files{"/etc/rc.conf": "apache24_flags=\"-D X\"\n"}, "kept kept"},
		"a file of its own":   {files{"/etc/rc.conf": "apache24_flags=\"-DX\"\n", own: "apache24_flags=\"\"\n"}, "kept kept_not"},
		"that says something": {files{"/etc/rc.conf": "apache24_flags=\"-DX\"\n", own: "apache24_enable=YES\n"}, "kept kept"},
		"a variable":          {files{"/etc/rc.conf": "apache24_flags=\"$more\"\n"}, "kept kept kept_not"},
		"profiles":            {files{"/etc/rc.conf": "apache24_profiles=\"a b\"\n"}, "kept kept kept_not"},
		"no rc.conf":          {nil, "kept kept kept_not"},
	} {
		all := files{"/usr/local/etc/apache24/httpd.conf": text, script + "apache24": ""}
		for file, text := range test.files {
			all[file] = text
		}
		if got := strings.Join(keptWords(t, Apache, all), " "); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
	got := keptWords(t, ProFTPD, files{"/usr/local/etc/proftpd.conf": text, script + "proftpd": "", "/etc/rc.conf": "proftpd_enable=YES\n"})
	if !slices.Equal(got, []string{"kept_not"}) {
		t.Errorf("ProFTPD: %q", got)
	}
	if got := keptWords(t, ProFTPD, files{"/usr/local/etc/proftpd.conf": text, "/etc/rc.conf": ""}); len(got) != 3 {
		t.Errorf("without the package's script: %q", got)
	}
}
