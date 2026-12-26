package servicesettings

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// strict fails RSA key transport, SHA-1 and RC4, as the built-in policy does beside TLS 1.3.
type strict struct{}

func (p strict) Classify(protocol, name string, primitives []string) judgement.Verdict {
	return p.ClassifyAs(protocol, "", name, primitives)
}

func (strict) ClassifyAs(_, use, _ string, primitives []string) judgement.Verdict {
	verdict := judgement.Verdict{Classification: judgement.Compliant}
	for _, p := range primitives {
		if slices.Contains([]string{"RSA-key-transport", "HMAC-SHA-1", "RC4"}, p) || use != subject.UseClassicalFallback && p == "ECDHE" {
			verdict.Classification = judgement.NonCompliant
			verdict.Reasons = append(verdict.Reasons, judgement.Reason{Primitives: []string{p}, Text: "bad"})
		}
	}
	return verdict
}

// noting keeps the findings.
type noting struct {
	subject.HostFindings
	found *[]string
}

func (noting) Judge(string, string, judgement.Verdict) {}
func (n noting) NoteAbout(_, problem string, verdict judgement.Verdict) {
	*n.found = append(*n.found, problem+" ("+verdict.Reason()+")")
}

// cipherFindings judges settings and gives what is said about cipher suites.
func cipherFindings(settings ...servicereport.Setting) string {
	found := []string{}
	Subject{}.Judge(&hostreport.Report{ServiceSettings: settings}, strict{}, noting{found: &found})
	found = slices.DeleteFunc(found, func(line string) bool { return !strings.HasPrefix(line, "allows ") })
	return strings.Join(found, "; ")
}

// Each program's own setting is judged, and nothing else it has.
func TestCipherSettings(t *testing.T) {
	const bad = "allows cipher suite AES128-GCM-SHA256 (RSA-key-transport: bad)"
	const list = "ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256"
	for _, test := range []struct{ service, name, value, want string }{
		{"nginx", "ssl_ciphers", list, bad},
		{"nginx", "ssl_ciphers", "ECDHE-RSA-AES128-GCM-SHA256", ""},
		{"nginx", "ssl_ciphers", "$ciphers", ""},
		{"nginx", "ssl_conf_command", "CipherString " + list, bad},
		{"nginx", "ssl_conf_command", "Ciphersuites " + list, ""},
		{"nginx", "ssl_ecdh_curve", list, ""},
		{"Apache", "sslciphersuite", list, bad},
		{"Apache", "sslciphersuite", "SSL " + list, bad},
		{"Apache", "sslciphersuite", "TLSv1.3 " + list, ""},
		{"Apache", "sslopensslconfcmd", "CipherString " + list, bad},
		{"Apache", "sslciphersuite", "PROFILE=SYSTEM", ""},
		{"PostgreSQL", "ssl_ciphers", list, bad},
		{"MySQL", "ssl_cipher", list, bad},
		{"MariaDB", "admin_ssl_cipher", list, bad},
		{"Dovecot", "ssl_cipher_list", list, bad},
		{"HAProxy", "ssl-default-bind-ciphers", list, bad},
		{"HAProxy", "server ciphers", list, bad},
		{"HAProxy", "bind ciphersuites", list, ""},
		{"ProFTPD", "tlsciphersuite", list, bad},
		{"vsftpd", "ssl_ciphers", list, bad},
		{"OpenLDAP (slapd)", "tlsciphersuite", list, bad},
		{"OpenLDAP (slapd)", "tlsciphersuite", "SECURE256:-VERS-TLS1.1", // GnuTLS's form
			"allows 2 cipher suites, such as TLS_RSA_WITH_AES_256_GCM_SHA384 (RSA-key-transport: bad)"},
		{"OpenLDAP (slapd)", "olctlsciphersuite", "SECURE256:-RSA", ""},
		{"Samba", "tls priority", "SECURE256", "allows 2 cipher suites, such as TLS_RSA_WITH_AES_256_GCM_SHA384 (RSA-key-transport: bad)"},
		{"Samba", "tls priority", "NORMAL:-VERS-SSL3.0:+GROUP-X25519-MLKEM768", ""}, // GnuTLS's own suites, and the guide's advice
		{"Samba", "tls priority", "NORMAL:-RSA:-SHA1", ""},
		{"Samba", "tls priority", "NONE:+VERS-ALL:+ECDHE-RSA:+ARCFOUR-128:+SHA1", "allows cipher suite TLS_ECDHE_RSA_WITH_RC4_128_SHA (RC4: bad)"},
		{"OpenVPN", "tls-cipher", "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256:TLS-RSA-WITH-AES-128-GCM-SHA256", bad},
		{"stunnel", "ciphers", list, bad},
		{"lighttpd", "ssl.cipher-list", list, bad},
		{"lighttpd", servicereport.LighttpdCommand, "CipherString " + list, bad},
		{"Squid", "https_port cipher", list, bad},
		{"Redis", "tls-ciphers", list, bad},
		{"Valkey", "tls-ciphers", list, bad},
		{"coturn", "cipher-list", list, bad},
		{"Caddy", "ciphers", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_128_GCM_SHA256", bad},
		{"Caddy", "s.tls_connection_policies.cipher_suites", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_128_GCM_SHA256", bad},
		{"Samba", "tls priority", "NONE:+VERS-ALL:+VERS-TLS1.3:+RSA:+AES-128-GCM:+AEAD", "allows cipher suite TLS_RSA_WITH_AES_128_GCM_SHA256 (RSA-key-transport: bad)"}, // TLS 1.2 is on too
		{"Exim", "tls_require_ciphers", "AES128-GCM-SHA256", bad},
		{"Exim", "transport tls_require_ciphers", "AES128-GCM-SHA256", bad},
		{"Exim", "transport tls_require_ciphers", "NONE:+VERS-ALL:+RSA:+AES-128-GCM:+AEAD", "allows cipher suite TLS_RSA_WITH_AES_128_GCM_SHA256 (RSA-key-transport: bad)"},
		{"Exim", "transport tls_require_ciphers", "REMOTE_SMTP_CIPHERS", ""}, // a macro
		{"Exim", "transport tls_require_ciphers", "${if eq{a}{b}{RC4-SHA}{x}}", ""},
		{"Envoy", "UpstreamTlsContext cipher_suites", "AES128-GCM-SHA256", bad},
		{"Traefik", "cipherSuites", "TLS_RSA_WITH_AES_128_GCM_SHA256", bad},
		{"Traefik", "serversTransports.cipherSuites", "TLS_RSA_WITH_AES_128_GCM_SHA256", bad},
		{"Envoy", "cipher_suites", "[ECDHE-RSA-AES128-GCM-SHA256|ECDHE-RSA-CHACHA20-POLY1305] AES128-GCM-SHA256", bad},
		{"MongoDB", "setparameter.opensslcipherconfig", list, bad},
		{"Prosody", "ssl.ciphers", list, bad},
		{"ejabberd", "c2s_ciphers", list, bad},
		{"ejabberd", "listen.ciphers", list, bad},
		{"ejabberd", "listen.protocol_options", list, ""},
		{"nginx", "ssl_ciphers", "ECDHE+AES128+SHA1:!aECDSA:AES128-SHA",
			"allows cipher suite AES128-SHA (RSA-key-transport: bad); allows 2 cipher suites, such as AES128-SHA (HMAC-SHA-1: bad)"},
		{"nginx", "ssl_ciphers", "ECDHE-RSA-RC4-SHA:!SHA256",
			"allows cipher suite ECDHE-RSA-RC4-SHA, if its TLS library still has it (RC4: bad)"},
		{"nginx", "ssl_ciphers", "DES-CBC3-SHA:AES128-SHA", // each apart, though both have SHA-1
			"allows cipher suite AES128-SHA (RSA-key-transport: bad); allows cipher suite AES128-SHA (HMAC-SHA-1: bad); " +
				"allows cipher suite DES-CBC3-SHA, if its TLS library still has it (RSA-key-transport: bad); " +
				"allows cipher suite DES-CBC3-SHA, if its TLS library still has it (HMAC-SHA-1: bad)"},
		{"nginx", "ssl_ciphers", "ECDHE+AESGCM:ECDHE+CHACHA20", ""},    // the list the guide gives
		{"nginx", "ssl_ciphers", "HIGH:!kRSA:!SHA1", ""},               // and its advice
		{"nginx", "ssl_ciphers", "PSK:aDSS:SRP:aNULL", ""},             // not usable without more
		{"nginx", "ssl_ciphers", "ALL:!kRSA:!AES:!CAMELLIA:!ARIA", ""}, // the old ones are not meant
	} {
		if got := cipherFindings(servicereport.Setting{Service: test.service, Name: test.name, Value: test.value, File: "/f", Line: 1}); got != test.want {
			t.Errorf("%s %s %s:\n got %s\nwant %s", test.service, test.name, test.value, got, test.want)
		}
	}
}

// A list is not used where only TLS 1.3 is allowed, or where the setting itself is not.
func TestCipherSettingsUnused(t *testing.T) {
	list := servicereport.Setting{Service: "nginx", Name: "ssl_ciphers", Value: "AES128-SHA256", File: "/f", Line: 2, Ports: []int{443}}
	versions := func(value string, ports ...int) servicereport.Setting {
		return servicereport.Setting{Service: "nginx", Name: "ssl_protocols", Value: value, File: "/f", Line: 1, Ports: ports}
	}
	unused, local := list, list
	unused.Unused = servicereport.UnusedReplaced
	local.LocalOnly = true
	bind := func(name, value string, line int) servicereport.Setting {
		return servicereport.Setting{Service: "HAProxy", Name: "bind " + name, Value: value, File: "/h", Line: line}
	}
	for name, test := range map[string]struct {
		settings []servicereport.Setting
		found    bool
	}{
		"alone":                   {[]servicereport.Setting{list}, true},
		"TLS 1.3 only":            {[]servicereport.Setting{list, versions("TLSv1.3", 443, 8443)}, false},
		"TLS 1.2 too":             {[]servicereport.Setting{list, versions("TLSv1.2 TLSv1.3", 443)}, true},
		"two sites":               {[]servicereport.Setting{list, versions("TLSv1.3", 443), versions("TLSv1.2 TLSv1.3", 443)}, true},
		"TLS 1.3 only, elsewhere": {[]servicereport.Setting{list, versions("TLSv1.3", 8443)}, true},
		"ports not known":         {[]servicereport.Setting{list, versions("TLSv1.3")}, true},
		"replaced":                {[]servicereport.Setting{unused}, false},
		"local":                   {[]servicereport.Setting{local}, false},
		"same bind line":          {[]servicereport.Setting{bind("ciphers", "AES128-SHA256", 3), bind("ssl-min-ver", "TLSv1.3", 3)}, false},
		"another bind line":       {[]servicereport.Setting{bind("ciphers", "AES128-SHA256", 3), bind("ssl-min-ver", "TLSv1.3", 4)}, true},
	} {
		if got := cipherFindings(test.settings...); (got != "") != test.found {
			t.Errorf("%s: %q", name, got)
		}
	}
}
