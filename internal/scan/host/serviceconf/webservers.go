package serviceconf

// The sites of nginx and Apache, and where each takes TLS connections. A web server can
// have several sites on one address, and which of them a client gets is settled in two
// steps: the address it connected to gives a group of sites, and the name it sends one
// of the group. The first of the group (Default) also answers when no name fits, and
// some TLS settings are taken from it for all of them.

import (
	"net"
	"slices"
	"strconv"
	"strings"
)

// WebAddress is somewhere a web server takes TLS connections.
type WebAddress struct {
	Host string // "" for every address of the machine
	Port int
	QUIC bool // HTTP/3, which has groups of its own
	// Default says that the site is the group's first.
	Default bool
	// LocalOnly says that only this machine can connect to it.
	LocalOnly bool
}

// group is what the sites of one group have in common.
func (a WebAddress) group() string {
	return a.Host + " " + strconv.Itoa(a.Port) + " " + strconv.FormatBool(a.QUIC)
}

// SameGroup says whether the sites at two addresses are in one group.
func (a WebAddress) SameGroup(b WebAddress) bool { return a.group() == b.group() }

// WebServer is one site.
type WebServer struct {
	// Block is the site's own, nil for what Apache serves outside its virtual hosts.
	Block *Block
	Names []string
	// Addresses are those it takes TLS on; none if it takes no TLS.
	Addresses []WebAddress
	// Unsure says that it has an address that was not understood.
	Unsure bool
}

// loopbackHost says whether an address in a listen line is this machine's own.
func loopbackHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// nginxListener is one listen line of a server.
type nginxListener struct {
	WebAddress
	tls, first bool
}

// NginxServers gives the servers of nginx's http, stream and mail sections. A server also
// takes TLS on an address where another server's listen line says "ssl" (tried with nginx 1.30), or,
// before 1.25.1, with "ssl on;". The first of a group is the one marked
// "default_server", or else the first in the file (tried with nginx 1.31; the stream
// section is the same). A mail server also takes TLS on a plain port, once the client asks
// ("starttls on;" or "only").
func NginxServers(lines []PlacedLine) []WebServer {
	type server struct {
		WebServer
		listeners []nginxListener
		ssl       bool // "ssl on;" or "starttls on;"
	}
	servers, order := map[*Block]*server{}, []*server{}
	tls := map[string]bool{}      // the groups that some server has TLS on
	first := map[string]*server{} // the first server of each group
	marked := map[string]bool{}   // the groups with one that is marked so
	forAll := map[*Block]bool{}   // the sections with TLS on for every server
	for _, line := range lines {
		on := false
		if len(line.Values) > 0 {
			value := line.Values[0]
			on = line.Word == "ssl" && value == "on" ||
				line.Word == "starttls" && (value == "on" || value == "only") && line.Block.Enclosing("mail") != nil
		}
		if isNginxSection(line.Block) {
			forAll[line.Block] = forAll[line.Block] || on
		}
		if !isNginxServer(line.Block) {
			continue
		}
		s := servers[line.Block]
		if s == nil {
			s = &server{WebServer: WebServer{Block: line.Block}}
			servers[line.Block] = s
			order = append(order, s)
		}
		switch line.Word {
		case "ssl", "starttls":
			s.ssl = s.ssl || on
		case "server_name":
			s.Names = append(s.Names, line.Values...)
		case "listen":
			l, ok := nginxListen(line.Values)
			if !ok {
				s.Unsure = true
				continue
			}
			s.listeners = append(s.listeners, l)
			group := l.group()
			tls[group] = tls[group] || l.tls
			if first[group] == nil || l.first && !marked[group] {
				first[group] = s
			}
			marked[group] = marked[group] || l.first
		}
	}
	found := []WebServer{}
	for _, s := range order {
		for _, l := range s.listeners {
			if tls[l.group()] || s.ssl || forAll[s.Block.Parent] {
				l.Default = first[l.group()] == s
				s.Addresses = append(s.Addresses, l.WebAddress)
			}
		}
		found = append(found, s.WebServer)
	}
	return found
}

// isNginxSection says whether a block is one of nginx's sections that hold servers.
func isNginxSection(block *Block) bool {
	return block != nil && block.Parent == nil && slices.Contains([]string{"http", "stream", "mail"}, block.Name)
}

// isNginxServer says whether a block is a server in one of them.
func isNginxServer(block *Block) bool {
	return block != nil && block.Name == "server" && isNginxSection(block.Parent)
}

// nginxWeb gives the web servers among nginx's: those of the http section.
func nginxWeb(servers []WebServer) []WebServer {
	return slices.DeleteFunc(servers, func(s WebServer) bool { return s.Block.Parent.Name != "http" })
}

// nginxListen reads a listen line's values ("443 ssl http2", "[::]:8443 ssl",
// "192.0.2.1:443 ssl"). It is TLS if ssl or quic is among the flags. ok is
// false for a socket file, and for what is not a port.
func nginxListen(values []string) (l nginxListener, ok bool) {
	if len(values) == 0 || strings.HasPrefix(values[0], "unix:") {
		return nginxListener{}, false
	}
	address := values[0]
	if _, err := strconv.Atoi(address); err == nil { // just a port
		address = "*:" + address
	} else if !strings.Contains(address, ":") || strings.HasSuffix(address, "]") {
		address += ":80" // an address alone
	}
	colon := strings.LastIndex(address, ":")
	port, err := strconv.Atoi(address[colon+1:])
	if err != nil || port < 1 || port > 65535 {
		return nginxListener{}, false
	}
	l.Host, l.Port = address[:colon], port
	if l.Host == "*" || l.Host == "0.0.0.0" {
		l.Host = ""
	}
	l.LocalOnly = loopbackHost(l.Host)
	l.QUIC = slices.Contains(values[1:], "quic")
	l.tls = l.QUIC || slices.Contains(values[1:], "ssl")
	l.first = slices.Contains(values[1:], "default_server") || slices.Contains(values[1:], "default")
	return l, true
}

// ApacheServers gives Apache's virtual hosts, and what it serves outside them if that
// takes TLS. They take TLS with "SSLEngine on" in the host or for the whole server, or,
// if nothing is said, on a port whose Listen line ends in "https", as 443 does by itself
// (tried with Apache 2.4.72).
func ApacheServers(lines []PlacedLine) []WebServer {
	type host struct {
		WebServer
		engine string
	}
	hosts, order := map[*Block]*host{}, []*host{}
	https := map[int]bool{443: true}
	listens := []WebAddress{}
	engine := "" // the whole server's
	for _, line := range lines {
		value := ""
		if len(line.Values) > 0 {
			value = line.Values[0]
		}
		// The host may hold others, such as <IfModule>.
		block := line.Block.Enclosing("virtualhost")
		if block == nil {
			switch line.Word {
			case "sslengine":
				engine = value
			case "listen":
				if !strings.Contains(value, ":") {
					value = "*:" + value
				}
				if address, ok := apacheAddress(value); ok {
					listens = append(listens, address)
					if len(line.Values) > 1 {
						https[address.Port] = strings.EqualFold(line.Values[1], "https")
					}
				}
			}
			continue
		}
		h := hosts[block]
		if h == nil {
			h = &host{WebServer: WebServer{Block: block}}
			hosts[block] = h
			order = append(order, h)
		}
		switch line.Word {
		case "servername", "serveralias":
			for _, name := range line.Values {
				if _, after, found := strings.Cut(name, "://"); found {
					name = after // "https://www.example.com:443"
				}
				h.Names = append(h.Names, withoutPort(name))
			}
		case "sslengine":
			h.engine = value
		}
	}
	found := []WebServer{}
	taken := map[string]bool{} // the groups that have their first host
	for _, h := range order {
		if h.engine == "" {
			h.engine = engine
		}
		for _, arg := range h.Block.Args {
			address, ok := apacheAddress(arg)
			if !ok {
				h.Unsure = true
				continue
			}
			address.Default = !taken[address.group()]
			taken[address.group()] = true
			if address.Host == "" {
				address.LocalOnly = onlyLocal(listens, address.Port)
			}
			if strings.EqualFold(h.engine, "on") || h.engine == "" && https[address.Port] {
				h.Addresses = append(h.Addresses, address)
			}
		}
		found = append(found, h.WebServer)
	}
	if strings.EqualFold(engine, "on") {
		main := WebServer{}
		for _, address := range listens {
			if !taken[WebAddress{Port: address.Port}.group()] && !taken[address.group()] {
				address.Default = true
				main.Addresses = append(main.Addresses, address)
			}
		}
		if len(main.Addresses) > 0 {
			found = append(found, main)
		}
	}
	return found
}

// onlyLocal says whether a port is listened on, and only for this machine.
func onlyLocal(listens []WebAddress, port int) bool {
	any := false
	for _, l := range listens {
		if l.Port == port {
			if !l.LocalOnly {
				return false
			}
			any = true
		}
	}
	return any
}

// apacheAddress reads an address of a <VirtualHost *:443 [::]:443> or Listen line.
// ok is false for one without a port of its own ("*", "*:*").
func apacheAddress(text string) (address WebAddress, ok bool) {
	colon := strings.LastIndex(text, ":")
	if colon < 0 {
		return WebAddress{}, false
	}
	port, err := strconv.Atoi(text[colon+1:])
	if err != nil || port < 1 || port > 65535 {
		return WebAddress{}, false
	}
	address = WebAddress{Host: strings.ToLower(text[:colon]), Port: port}
	if slices.Contains([]string{"*", "_default_", "0.0.0.0"}, address.Host) {
		address.Host = ""
	}
	address.LocalOnly = loopbackHost(address.Host)
	return address, true
}
