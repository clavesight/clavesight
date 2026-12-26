package serviceconf

import (
	"fmt"
	"testing"
)

// chatNames gives the names for each port as "5222 [a b] 5223 ...".
func chatNames(root string) string {
	text := ""
	for _, port := range WebHosts(root, nil) {
		text += fmt.Sprintf("%d %v ", port.Port, port.Names)
	}
	return text
}

func TestProsodyDomains(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/prosody/prosody.cfg.lua", `ssl = { enabled = false }
VirtualHost "Chat.example.com"
	enabled = true
VirtualHost "off.example.com"
	enabled = false
Include "conf.d/*.cfg.lua"
Component "rooms.example.com" "muc"
	ssl = { enabled = false }
VirtualHost "chat.example.com"
`)
	write(t, root, "/etc/prosody/conf.d/a.cfg.lua", "enabled = false\nVirtualHost \"other.example\"\n")
	want := "5222 [chat.example.com other.example] 5223 [chat.example.com other.example] 5269 [chat.example.com other.example rooms.example.com] "
	if got := chatNames(root); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestEjabberdDomains(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"a list":          {"hosts:\n  - \"a.example\"\n  - b.example\nlisten:\n  -\n    port: 5222\n", "[a.example b.example]"},
		"in brackets":     {"hosts: [a.example, 'b.example']\n", "[a.example b.example]"},
		"a macro":         {"define_macro:\n  HOST: a.example\n  PORT: 5222\nhosts:\n  - HOST\n  - x.@HOST@\n", "[a.example x.a.example]"},
		"defined below":   {"hosts:\n  - HOST\ndefine_macro:\n  HOST: a.example\n", "[a.example]"},
		"macro elsewhere": {"hosts:\n  - \"@HOST@\"\n  - b.example\n", "[b.example]"},
		"another's hosts": {"acl:\n  hosts:\n    - x.example\nhosts:\n  - a.example\n", "[a.example]"},
	} {
		root := t.TempDir()
		write(t, root, "/etc/ejabberd/ejabberd.yml", c.text)
		want := "5222 " + c.want + " 5223 " + c.want + " 5269 " + c.want + " "
		if got := chatNames(root); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	root := t.TempDir()
	write(t, root, "/etc/ejabberd/ejabberd.yml", "loglevel: info\n")
	if got := chatNames(root); got != "" {
		t.Errorf("no hosts: %s", got)
	}
}

func TestEjabberdCertificates(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ejabberd/ejabberd.yml", "define_macro:\n  DIR: /srv/tls\ncertfiles:\n  - \"@DIR@/*.pem\"\n  - /srv/tls/a.pem\n  - b.pem\n  - /srv/none.pem\n")
	write(t, root, "/srv/tls/a.pem", "")
	write(t, root, "/srv/tls/b.pem", "")
	got := fmt.Sprint(EjabberdCertificates(root))
	if want := "[{/etc/ejabberd/ejabberd.yml /srv/tls/a.pem } {/etc/ejabberd/ejabberd.yml /srv/tls/b.pem }]"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
