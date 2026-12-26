package serviceconf

// Caddy's settings as JSON, its own form, which a Caddyfile is turned into. They are in a
// file that --config names, or in the one where Caddy saves what it runs with, which
// --resume goes back to: that is how a Caddy works that is set up through its API.
//
//	{"apps": {"http": {"servers": {"srv0": {
//	    "listen": [":443"],
//	    "routes": [{"match": [{"host": ["a.example"]}], "handle": [{
//	        "handler": "reverse_proxy",
//	        "transport": {"protocol": "http", "tls": {"curves": ["x25519"]}},
//	        "upstreams": [{"dial": "192.0.2.1:443"}]}]}],
//	    "tls_connection_policies": [{"match": {"sni": ["a.example"]},
//	        "curves": ["x25519"], "protocol_max": "tls1.2"}]}}}}}
//
// Tried 2026-12-26 with 2.11.9: "curves" is all it accepts, an empty list is the same as
// none, and "protocol_max" switches TLS 1.3 off. A connection has the settings of the first
// policy whose names it asks for. The names in the JSON count in any capitals. The port for
// plain HTTP never takes TLS, whatever policies its server has. Any other does if there is a
// policy, or a site with a name, unless "automatic_https" is off.
//
// The files can hold secrets, such as the key to a DNS service: only what is asked for here
// leaves this file. Not read: other apps than "http", such as add-ons for plain TCP.

import (
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// CaddyOption is one TLS setting.
type CaddyOption struct {
	Path string
	// Line is 0 in a file that is all one line, as Caddy saves it: the line would then
	// say of any two settings that they belong together.
	Line int
	// Name is the way to it, from the server's name: "srv0.tls_connection_policies.curves".
	// The name that a policy is for, or the server behind a proxy, follows in brackets.
	Name   string
	Values []string
	// Listen are the addresses of its server: ":443", "tcp/127.0.0.1:8443".
	Listen []string
	// Plain says that its server takes no TLS.
	Plain bool
	// Onward says that it is for the servers behind Caddy, and Servers are their addresses,
	// if all are known.
	Onward  bool
	Servers []string
}

// caddyPolicyOptions are the settings of a policy that are kept.
var caddyPolicyOptions = []string{"curves", "protocol_min", "protocol_max", "cipher_suites"}

// maxCaddyFolders is how many folders inside each other are looked into for certificates.
const maxCaddyFolders = 10

// caddyServer is one of the servers in the JSON.
type caddyServer struct {
	name   string
	listen []string
	hosts  []string // the names of its sites
	// policies says that it has a policy with something in it, and manual that Caddy does
	// not switch TLS on by itself.
	policies, manual bool
}

// caddyJSON is one such file.
type caddyJSON struct {
	path     string
	oneLine  bool
	settings []keyedSetting
	servers  map[int]*caddyServer // by the number of its map (keyedSetting.ids)
	order    []int
	httpPort string
}

// caddyServerDepth is how many maps lead to a server, itself included: the whole, "apps",
// "http", "servers" and it.
const caddyServerDepth = 5

// caddyJSON reads the file that a running Caddy was told of, nil if it is not JSON. A layout
// without such a file has none: Caddy reads what is in the usual places as a Caddyfile.
func (l Layout) caddyJSON(root string) *caddyJSON {
	if l.Name != Caddy.Name || len(l.named) == 0 {
		return nil
	}
	data, err := rootfs.ReadFile(root, l.named[0], maxFile)
	if err != nil || !json.Valid(data) {
		return nil
	}
	text := strings.TrimSpace(string(data))
	file := &caddyJSON{path: l.named[0], oneLine: !strings.Contains(text, "\n"), servers: map[int]*caddyServer{}, httpPort: "80"}
	if !file.oneLine {
		text = string(data) // with its first lines, if they are empty
	}
	file.settings = yamlSettings(text)
	for _, s := range file.settings {
		if keysAre(s.keys, "apps", "http", "http_port") && len(s.values) == 1 {
			file.httpPort = s.values[0]
		}
		server := file.serverOf(s)
		if server == nil {
			continue
		}
		switch inside := s.keys[4:]; {
		case keysAre(inside, "listen"):
			server.listen = s.values
		case keysAre(inside, "routes", "match", "host"), keysAre(inside, "tls_connection_policies", "match", "sni"):
			server.hosts = append(server.hosts, s.values...)
		case keysAre(inside, "automatic_https", "disable"):
			server.manual = len(s.values) == 1 && s.values[0] == "true"
		}
		server.policies = server.policies || strings.EqualFold(s.keys[4], "tls_connection_policies")
	}
	return file
}

// serverOf gives the server that a setting is in, nil if it is in none.
func (f *caddyJSON) serverOf(s keyedSetting) *caddyServer {
	if len(s.keys) < 5 || len(s.ids) < caddyServerDepth || !keysAre(s.keys[:4], "apps", "http", "servers", "*") {
		return nil
	}
	id := s.ids[caddyServerDepth-1]
	if f.servers[id] == nil {
		f.servers[id] = &caddyServer{name: s.keys[3]}
		f.order = append(f.order, id)
	}
	return f.servers[id]
}

// CaddyJSONOptions gives the TLS settings of a running Caddy that has them as JSON.
func CaddyJSONOptions(root string, layout Layout) []CaddyOption {
	options := []CaddyOption{}
	file := layout.caddyJSON(root)
	if file == nil {
		return options
	}
	// By the map they are in: the names a policy is for, and the servers behind a proxy.
	names, behind, unsure := map[int][]string{}, map[int][]string{}, map[int]bool{}
	for _, s := range file.settings {
		if file.serverOf(s) == nil {
			continue
		}
		switch at := len(s.ids); {
		case keysAre(s.keys[4:], "tls_connection_policies", "match", "sni"):
			names[s.ids[at-2]] = s.values
		case keysEnd(s.keys, "upstreams", "dial"):
			behind[s.ids[at-2]] = append(behind[s.ids[at-2]], s.values...)
		}
		// Servers found while Caddy runs, whatever way is used.
		if i := slices.IndexFunc(s.keys, func(key string) bool { return strings.EqualFold(key, "dynamic_upstreams") }); i >= 0 {
			for _, id := range s.ids {
				unsure[id] = true
			}
		}
	}
	seen := map[string]int{}
	for _, s := range file.settings {
		server := file.serverOf(s)
		if server == nil || s.unread || len(s.values) == 0 {
			continue
		}
		last := strings.ToLower(s.keys[len(s.keys)-1])
		option := CaddyOption{Path: file.path, Line: s.line, Values: s.values, Listen: server.listen, Plain: file.plain(server)}
		if file.oneLine {
			option.Line = 0
		}
		switch at := len(s.ids); {
		case keysAre(s.keys[4:], "tls_connection_policies", "*") && slices.Contains(caddyPolicyOptions, last):
			option.Name = server.name + ".tls_connection_policies" + inBrackets(names[s.ids[at-1]]) + "." + last
		case keysEnd(s.keys, "transport", "tls", "curves"):
			proxy := s.ids[at-3]
			option.Onward = true
			option.Name = server.name + ".transport" + inBrackets(behind[proxy]) + ".tls." + last
			if !unsure[proxy] {
				option.Servers = behind[proxy]
			}
		default:
			continue
		}
		// Two proxies can have the same server behind them, and one line for both.
		if seen[option.Name]++; seen[option.Name] > 1 {
			place := strings.LastIndex(option.Name, "."+last)
			option.Name = option.Name[:place] + "#" + strconv.Itoa(seen[option.Name]) + option.Name[place:]
		}
		options = append(options, option)
	}
	return options
}

// plain says whether a server surely takes no TLS: it listens only on the port for plain HTTP.
func (f *caddyJSON) plain(server *caddyServer) bool {
	return len(server.listen) > 0 && !slices.ContainsFunc(server.listen, func(address string) bool { return !f.plainAddress(address) })
}

func (f *caddyJSON) plainAddress(address string) bool {
	_, plain := CaddyListen(address)
	return strings.HasSuffix(plain, ":"+f.httpPort)
}

// inBrackets is "[a.example]" for the first of these, "" for none.
func inBrackets(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return "[" + names[0] + "]"
}

// CaddyListen gives the port of an address that a server listens on, and the address without
// its network: "tcp/127.0.0.1:8443" is 8443 and "127.0.0.1:8443". The port is 0 for a socket,
// a range or what is known only when Caddy runs.
func CaddyListen(address string) (port int, plain string) {
	if network, rest, has := strings.Cut(address, "/"); has && !strings.ContainsAny(network, ":[") {
		if strings.HasPrefix(network, "unix") || strings.HasPrefix(network, "fd") {
			return 0, address
		}
		address = rest
	}
	return portAfterColon(address), address
}

// sites gives the servers that take TLS, each with its names on its ports.
func (f *caddyJSON) sites() []site {
	found := []site{}
	for _, id := range f.order {
		server, one := f.servers[id], site{}
		for _, address := range server.listen {
			if port, _ := CaddyListen(address); port > 0 && !f.plainAddress(address) {
				one.ports = appendNew(one.ports, port)
			}
		}
		for _, name := range server.hosts {
			if !slices.Contains(one.names, name) && !strings.ContainsAny(name, "{}") {
				one.names = append(one.names, name)
			}
		}
		// One without names tells nothing that connecting to it would not.
		if len(one.ports) > 0 && len(one.names) > 0 && (server.policies || !server.manual) {
			found = append(found, one)
		}
	}
	return found
}

// inFolders gives the certificates in the folders that "load_folders" names. Caddy takes each
// file in them, and in the folders below, that ends in ".pem" and holds its key as well.
func (f *caddyJSON) inFolders(names namesFrom) []NamedCertificate {
	found := []NamedCertificate{}
	var look func(folder string, depth int)
	look = func(folder string, depth int) {
		entries, err := rootfs.ReadDir(names.root, folder)
		if err != nil || depth > maxCaddyFolders {
			return
		}
		for _, entry := range entries {
			file := path.Join(folder, entry.Name())
			switch {
			case entry.IsDir():
				look(file, depth+1)
			case strings.HasSuffix(entry.Name(), ".pem") && len(found) < maxFiles:
				found = append(found, NamedCertificate{Config: f.path, Certificate: file, Key: file})
			}
		}
	}
	for _, s := range f.settings {
		if !keysAre(s.keys, "apps", "tls", "certificates", "load_folders") {
			continue
		}
		for _, name := range s.values {
			if folder := names.full(name); folder != "" && folder != "/" { // "/" is every file there is
				look(folder, 0)
			}
		}
	}
	return found
}
