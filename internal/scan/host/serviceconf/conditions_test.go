package serviceconf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// proftpdWords gives the settings "Kept..." that count, for files by name.
func proftpdWords(t testing.TB, files map[string]string) []string {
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
	for _, config := range ProFTPD.Open(root) {
		for _, line := range config.InOrder() {
			if line.Word[0] == 'k' {
				words = append(words, line.Word)
			}
		}
	}
	return words
}

// Which parts count, as a real ProFTPD has it (each was tried with "proftpd -t" and a word it
// does not know, 2026-12-25). The options file is there and has none.
func TestConditions(t *testing.T) {
	kept, none := []string{"kept"}, []string{}
	for name, test := range map[string]struct {
		text string
		want []string
	}{
		"off":                 {"<IfDefine X>\nKept a\n</IfDefine>\n", none},
		"defined":             {"Define X\n<IfDefine X>\nKept a\n</IfDefine>\n", kept},
		"defined after":       {"<IfDefine X>\nKept a\n</IfDefine>\nDefine X\n", none},
		"for restarts too":    {"Define X SURVIVE_RESTART\n<IfDefine X>\nKept a\n</IfDefine>\n", kept},
		"the second word":     {"Define X Y\n<IfDefine Y>\nKept a\n</IfDefine>\n", none},
		"not":                 {"<IfDefine !X>\nKept a\n</IfDefine>\n", kept},
		"not, defined":        {"Define X\n<IfDefine !X>\nKept a\n</IfDefine>\n", none},
		"other capitals":      {"Define x\n<IfDefine X>\nKept a\n</IfDefine>\n", none},
		"tag in capitals":     {"DEFINE X\n<IFDEFINE X>\nKept a\n</IFDEFINE>\n", kept},
		"quotes":              {"Define \"X\"\n<IfDefine \"X\">\nKept a\n</IfDefine>\n", kept},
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
	} {
		got := proftpdWords(t, map[string]string{"/etc/proftpd.conf": test.text, "/etc/other.conf": "Define Z\n", "/etc/sysconfig/proftpd": "PROFTPD_OPTIONS=\"\"\n"})
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// What the options file says, and when nobody knows: the part counts then.
func TestConditionsFromOptions(t *testing.T) {
	const red, debian = "/etc/sysconfig/proftpd", "/etc/default/proftpd"
	for name, test := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"no options file":      {nil, true},
		"none":                 {map[string]string{red: "# PROFTPD_OPTIONS=\"-DTLS\"\nPROFTPD_OPTIONS=\"\"\n"}, false},
		"no variable":          {map[string]string{red: "# nothing\n"}, false},
		"this one":             {map[string]string{red: "PROFTPD_OPTIONS=\"-DQOS -DTLS\"\n"}, true},
		"apart":                {map[string]string{red: "PROFTPD_OPTIONS='-d 3 -D TLS'\n"}, true},
		"long":                 {map[string]string{red: "PROFTPD_OPTIONS=--define=TLS\n"}, true},
		"long and apart":       {map[string]string{red: "PROFTPD_OPTIONS=\"--define TLS\"\n"}, true},
		"another":              {map[string]string{red: "PROFTPD_OPTIONS=\"-DTLSX -D\"\n"}, false},
		"the last counts":      {map[string]string{red: "PROFTPD_OPTIONS=-DTLS\nPROFTPD_OPTIONS=\n"}, false},
		"Debian's":             {map[string]string{debian: "OPTIONS=\"-DTLS\"\n"}, true},
		"Debian's, none":       {map[string]string{debian: "CONFIG_FILE=/etc/proftpd/proftpd.conf\nOPTIONS=\"\"\n"}, false},
		"worked out":           {map[string]string{debian: "OPTIONS=\"$MORE\"\n"}, true},
		"started another way":  {map[string]string{red: "PROFTPD_OPTIONS=\n", "/etc/systemd/system/proftpd.service.d/tls.conf": "[Service]\n"}, true},
		"another unit instead": {map[string]string{red: "PROFTPD_OPTIONS=\n", "/etc/systemd/system/proftpd.service": "[Service]\n"}, true},
	} {
		files := map[string]string{"/etc/proftpd.conf": "<IfDefine TLS>\nKept a\n</IfDefine>\n"}
		for path, text := range test.files {
			files[path] = text
		}
		if got := len(proftpdWords(t, files)) > 0; got != test.want {
			t.Errorf("%s: counts %v, want %v", name, got, test.want)
		}
	}
}

// Whatever a file holds, reading it ends, and a line that no condition is around counts.
func FuzzConditions(f *testing.F) {
	f.Add("<IfDefine X>\n<IfModule y>\n</IfDefine>\n")
	f.Add("Define X\n<IfDefine !X>\nInclude /etc/proftpd.conf\n")
	f.Add("<IfDefine \"!\">\n</IfDefine\n<IfDefine")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 4000 {
			return
		}
		got := proftpdWords(t, map[string]string{"/etc/proftpd.conf": "KeptFirst a\n" + text, "/etc/default/proftpd": "OPTIONS=\n"})
		if len(got) == 0 || got[0] != "keptfirst" {
			t.Errorf("the first line is lost: %q", got)
		}
	})
}
