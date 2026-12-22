package starttls

import "testing"

// Each row of the table is whole, and no two claim one name or port.
func TestProtocolTable(t *testing.T) {
	names, ports := map[string]bool{}, map[int]string{}
	for _, p := range Protocols() {
		if p.Name == "" || p.Service == "" || p.negotiate == nil || len(p.Ports) == 0 {
			t.Errorf("the row of %q is not complete", p.Name)
		}
		if names[p.Name] {
			t.Errorf("%s is there twice", p.Name)
		}
		names[p.Name] = true
		for _, port := range p.Ports {
			if ports[port] != "" {
				t.Errorf("port %d is both %s's and %s's", port, ports[port], p.Name)
			}
			ports[port] = p.Name
		}
		// Without either, a server could only be scanned by naming its
		// protocol.
		if p.Greets == nil && !p.ByPort {
			t.Errorf("%s is recognised by nothing", p.Name)
		}
	}
	if _, found := Named("https"); found || IsSupported("") {
		t.Error("a protocol that is not in the table was found")
	}
}

func TestByGreeting(t *testing.T) {
	for _, test := range []struct{ greeting, port, want string }{
		{"220 mail.example.com ESMTP Postfix\r\n", "25", SMTP},
		{"220 (vsFTPd 3.0.5)\r\n", "21", FTP},
		{"220 host LMTP server\r\n", "2003", LMTP},
		{"220 host Dovecot ready.\r\n", "24", LMTP},
		{"220 host Dovecot ready.\r\n", "25", ""},
		{"220 hello\r\n250 SMTP\r\n", "25", ""}, // only the first line counts
		{"* OK IMAP4rev1\r\n", "143", IMAP},
		{"+OK POP3\r\n", "110", POP3},
		{"200 news\r\n", "119", NNTP},
		{"201 news, no posting\r\n", "119", NNTP},
		{"\"IMPLEMENTATION\" \"Dovecot\"\r\n", "4190", Sieve},
		{"\"NOTIFY\" \"mailto\" \"SIEVE\"\r\n", "4190", Sieve},
		{":irc.example NOTICE * :*** Looking up\r\n", "6667", IRC},
		{"NOTICE AUTH :*** Looking up\r\n", "6667", IRC},
		{"SSH-2.0-x\r\n", "22", ""},
		{"", "25", ""},
	} {
		if got, _ := ByGreeting(Greeting{Text: test.greeting, Port: test.port}); got.Name != test.want {
			t.Errorf("%q on port %s: %q, want %q", test.greeting, test.port, got.Name, test.want)
		}
	}
}
