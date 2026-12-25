package serviceconf

// HAProxy's TLS sites, for WebHosts. HAProxy picks a certificate and a
// backend by the name the client sends, and says so in three places:
//
//	bind :443 ssl crt-list /etc/haproxy/crt.list   (names after each certificate)
//	acl is_shop ssl_fc_sni -i shop.example.com     (a rule on the name)
//	use_backend shop if { ssl_fc_sni -i shop.example.com blog.example.com }
//
// The sections ("frontend", "listen") are not in braces: one runs until the
// next section's keyword. A frontend's names are given to each of its TLS
// ports: a name that one of them does not serve gets the default answer there,
// which is left out of the report like any other. The certificates' own names are tried too (see the
// host scan), so this adds the names that only a rule or a list gives, such
// as the names a wildcard certificate covers.
//
// Not read: pattern files (-f), regular expressions (said to be skipped),
// "http-request set-var" and other ways of reaching the name, and a crt-list
// that is not an absolute path.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxCertList is the most of a crt-list file that is read.
const maxCertList = 1 << 20

// haproxySections are the words that start a section. Only "frontend" and "listen"
// have clients of their own.
var haproxySections = map[string]bool{
	"global": true, "defaults": true, "frontend": true, "backend": true, "listen": true,
	"userlist": true, "peers": true, "resolvers": true, "cache": true, "mailers": true,
	"program": true, "ring": true, "http-errors": true, "fcgi-app": true, "crt-store": true,
	"log-forward": true,
}

// HAProxySection says whether a line that begins with the word starts a section.
func HAProxySection(word string) bool { return haproxySections[word] }

// haproxySNIFetches are the sample fetches that give the name sent. The last
// two read it from a connection that HAProxy passes on without opening it.
var haproxySNIFetches = map[string]bool{"ssl_fc_sni": true, "req.ssl_sni": true, "req_ssl_sni": true}

// haproxyFetch reads a word of a rule as one of those fetches. It may be
// followed by converters ("ssl_fc_sni,lower") and, in the older way, end in how
// to compare ("ssl_fc_sni_end"), which is given as method.
func haproxyFetch(word string) (method string, ok bool) {
	word, _, _ = strings.Cut(word, ",")
	if haproxySNIFetches[word] {
		return "", true
	}
	if i := strings.LastIndex(word, "_"); i > 0 && haproxySNIFetches[word[:i]] {
		return word[i+1:], true
	}
	return "", false
}

// haproxyStops end the list of names after a fetch.
var haproxyStops = map[string]bool{"}": true, "if": true, "unless": true, "or": true, "||": true, "&&": true, "{": true}

// haproxySites gives the TLS sections of an HAProxy configuration.
func haproxySites(root string, config *Config) []site {
	result := []site{}
	var current *site
	var plain []int // the section's ports without "ssl"
	flush := func() {
		if current != nil && len(current.ports) > 0 {
			result = append(result, *current)
		}
		current, plain = nil, nil
	}
	config.Read(func(_ string, lines []Line) {
		for _, line := range lines {
			switch {
			case line.Word == "frontend" || line.Word == "listen":
				flush()
				current = &site{}
			case haproxySections[line.Word]:
				flush()
			case current == nil:
			case line.Word == "bind":
				ports, listed, tls := haproxyBind(root, line.Values)
				if !tls {
					plain = append(plain, ports...)
					continue
				}
				current.ports = append(current.ports, ports...)
				current.names = append(current.names, listed...)
			default:
				if slices.ContainsFunc(line.Values, passesTLSOn) {
					current.ports, plain = append(current.ports, plain...), nil
				}
				current.names = append(current.names, haproxyRuleNames(line.Values)...)
			}
		}
	})
	flush()
	return result
}

// passesTLSOn says whether a word of a rule reads the name from a connection
// that is passed on unopened. The section's ports then speak TLS though their
// bind lines have no "ssl" (they come before the rules in practice).
func passesTLSOn(word string) bool {
	_, ok := haproxyFetch(word)
	return ok && strings.HasPrefix(word, "req")
}

// haproxyBind gives the ports of a bind line ("bind :443,:8443 ssl crt ..."),
// the names its crt-list gives, and whether it opens TLS ("ssl").
func haproxyBind(root string, values []string) (ports []int, names []string, tls bool) {
	if len(values) == 0 {
		return nil, nil, false
	}
	for i, value := range values {
		switch value {
		case "ssl":
			tls = true
		case "crt-list":
			if i+1 < len(values) {
				names = append(names, certListNames(root, values[i+1])...)
			}
		}
	}
	for _, address := range strings.Split(values[0], ",") {
		// "*:443", ":::443", "[::]:443", "ipv4@10.0.0.1:443"; a range
		// ("8000-8010") and a socket file have no single port.
		port, err := strconv.Atoi(address[strings.LastIndex(address, ":")+1:])
		if strings.Contains(address, ":") && err == nil && port > 0 && port < 65536 {
			ports = append(ports, port)
		}
	}
	return ports, names, tls
}

// haproxyRuleNames gives the names a rule compares the name sent with: what
// follows ssl_fc_sni and the like, after its flags, up to the end of the
// condition. A regular expression, or a piece of a name, is given with a
// leading "~", as it names no one host.
func haproxyRuleNames(values []string) []string {
	names := []string{}
	collecting, method := false, ""
	for i := 0; i < len(values); i++ {
		value := values[i]
		if how, ok := haproxyFetch(value); ok {
			collecting, method = true, how
			continue
		}
		switch {
		case !collecting:
		case haproxyStops[value]:
			collecting = false
		case value == "-m" && i+1 < len(values):
			i++
			method = values[i]
		case value == "-f" && i+1 < len(values):
			i++ // a file of patterns is not read
		case strings.HasPrefix(value, "-"): // -i and the like
		case method == "reg" || method == "sub" || method == "beg": // no whole name
			names = append(names, "~"+value)
		default:
			names = append(names, value)
		}
	}
	return names
}

// bracketed is an option group in a crt-list line: "[alpn h2,http/1.1]".
var bracketed = regexp.MustCompile(`\[[^\]]*\]`)

// certListNames reads the names a crt-list file gives, one line each:
// "/etc/haproxy/a.pem [alpn h2] shop.example.com !old.example.com".
func certListNames(root, file string) []string {
	names := []string{}
	for _, fields := range certListLines(root, file) {
		for _, name := range fields[1:] { // the first is the certificate
			if !strings.HasPrefix(name, "!") { // "!name" is a name it is not for
				names = append(names, name)
			}
		}
	}
	return names
}

// certListLines gives the words of each line of a crt-list file, without its
// options and comments. nil if it cannot be read, or its path is not absolute.
func certListLines(root, file string) [][]string {
	if !strings.HasPrefix(file, "/") {
		return nil
	}
	data, err := rootfs.ReadFile(root, file, maxCertList)
	if err != nil {
		return nil
	}
	lines := [][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if fields := strings.Fields(bracketed.ReplaceAllString(line, " ")); len(fields) > 0 {
			lines = append(lines, fields)
		}
	}
	return lines
}

// CertListFiles gives the certificates a crt-list file names, as it writes them.
func CertListFiles(root, file string) []string {
	files := []string{}
	for _, fields := range certListLines(root, file) {
		files = append(files, fields[0])
	}
	return files
}
