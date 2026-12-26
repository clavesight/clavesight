package output

import (
	"html"
	"strings"
	"testing"
)

// Each text has its paths between brackets, as they are to be drawn.
func TestMarkExactPaths(t *testing.T) {
	for _, want := range []string{
		"[/etc/ssl/openssl.cnf]",
		"[/usr/sbin/sshd] (OpenSSH 10.6)",
		"[/usr/lib/libcrypto.so.3], [/usr/lib/libcrypto.so.4]",
		"[/dev] (in memory, tmpfs); [/proc] (not real files, proc)",
		"/ (1208 folders, 18080 files)",
		"key file next to it ([/etc/pki/tls/private/exim.pem])",
		"Set in [/etc/ssh/crypto.conf].",
		"[/etc/ssl/untrusted]:",
		"open [/dev/tpmrm0]: no such file or directory",
		"KexAlgorithms from “[/etc/ssh/sshd_config]”",
		"[/etc/apache2@two/ssl.crt/t.crt] line 7",
		"[~/.ssh/config] and [~/.cache]",
		`[C:\] (15917 folders)`,
		`[C:\System Volume Information] (not readable)`,
		`[C:\Windows\System32\libcrypto.dll], and 3 more`,
		`[C:\Program Files (x86)\Some Thing\bin\ssl.dll] (OpenSSL 3.5)`,
		`[C:\a.dll] and [D:\b c\d.dll]`,
		`[HKLM\SOFTWARE\Policies]: none`,
		"[/Library/Application Support/Thing/ssl.dylib] (copy)",
		"[/opt/<b>/x]",
		// Not paths.
		"SHA256:/H6vlqjb7bHePiRZL+/BZN0",
		"TLS/SSH, and/or, 3 / 4, TLS / SSH",
		"https://example.com/etc/x and http://a/b",
		"/C=GB/O=Example/CN=Root",
		`O=VeriSign\, Inc.`,
		"AES-256/GCM (128/256)",
		"",
	} {
		if strings.Contains(want, "<b>") {
			want = "[/opt/]<b>/x" // a name of no real use: what is left is drawn as words, and escaped
		}
		text := strings.NewReplacer("[", "", "]", "").Replace(want)
		got := markExact(text, func(s string) string { return s })
		got = strings.NewReplacer(pathStart, "[", pathEnd, "]").Replace(got)
		if got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	if got := markExact(`<i> /a&b/<script>`, html.EscapeString); got != `&lt;i&gt; <span class="path">/a&amp;b/</span>&lt;script&gt;` {
		t.Errorf("not escaped: %s", got)
	}
}
