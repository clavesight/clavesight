package servicesettings

// RabbitMQ. Its TLS is not OpenSSL's but that of Erlang, the language it is written
// in, so what it accepts depends on the Erlang it runs on. Erlang's TLS library has its
// version in the name of its folder ("ssl-11.8").
//
// Tried 2026-12-24 with the official images:
//
//   - 3.13 to 4.3, on Erlang 26 and 27 (ssl 11.1 and 11.2): classical groups only.
//   - 4.4.2 on Erlang 29 (ssl 11.8): X25519MLKEM768 is accepted.
//   - "supported_groups" came with 4.3: an older one does not start with it. A name
//     that Erlang does not know is passed over (x25519mlkem768 on Erlang 27).
//
// Asking Erlang itself for its default groups: 27 (ssl 11.2) and 28.0 (11.3) have no
// ML-KEM, 28.1 and 28.2 (11.4) have it only on its own (mlkem768, which hardly any
// client offers), 28.3 (11.5) has x25519mlkem768 last, and 29.0 (11.7) has it first.
//
// All of that is for an Erlang built with OpenSSL 3.5 or later. With an older one
// even Erlang 29 has classical groups only (libfiles/erlang.go).
//
// Not read: advanced.config, which is written in Erlang.

import (
	"net"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

const (
	rabbitGroups   = "ssl_options.supported_groups"
	rabbitVersions = "ssl_options.versions"
	// The same for the management pages, which have settings of their own.
	rabbitPageVersions = "management.ssl.versions"
	// erlangLibrary names what is not a setting: the TLS library of an older Erlang.
	erlangLibrary = "Erlang's TLS library"
)

// erlangFolders are where Erlang's libraries are: Debian's and Red Hat's packages,
// FreeBSD's and those built from source, and the official container image's.
var erlangFolders = []string{"/usr/lib/erlang/lib", "/usr/lib64/erlang/lib", "/usr/local/lib/erlang/lib", "/opt/erlang/lib/erlang/lib"}

// firstHybridSSL is the first version of Erlang's TLS library with x25519mlkem768.
var firstHybridSSL = []int{11, 5}

var rabbitMQ = service{
	names:   []string{serviceconf.RabbitMQ.Name},
	read:    readRabbitMQ,
	builtIn: erlangLibrary,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case erlangLibrary:
			return "has no hybrid group, such as X25519MLKEM768", "run RabbitMQ on Erlang 29 or later, built with OpenSSL 3.5 or later"
		case rabbitGroups:
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "add `x25519mlkem768` to the list, or remove it, with Erlang 29 or later (an older one may not have that group)"
			}
		case rabbitVersions, rabbitPageVersions:
			if !slices.Contains(strings.Fields(s.Value), "tlsv1.3") {
				return noTLS13, "add `tlsv1.3` to the list, or remove it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == rabbitVersions || s.Name == rabbitPageVersions {
			return strings.Fields(s.Value)
		}
		return nil
	},
}

// readRabbitMQ gives the TLS settings, if TLS is on for a port, and the TLS
// library of an Erlang that has no hybrid group.
func readRabbitMQ(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.RabbitMQ
	if !installed(root, []string{"rabbitmq-server"}) {
		return found
	}
	// Its files are read one after the other, and the last value counts.
	values, order := effective{}, []string{}
	for _, config := range layout.Open(root) {
		for _, line := range config.InOrder() {
			if _, again := values[line.Word]; !again {
				order = append(order, line.Word)
			}
			values[line.Word] = settingOf(line)
		}
	}
	messages, local := rabbitListens(values, order, "listeners.ssl.")
	page := values["management.ssl.port"]
	pageAddress, pageBound := values["management.ssl.ip"]
	pageLocal := pageBound && localOnly(pageAddress.Value)
	add := func(s servicereport.Setting, local bool) {
		s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
		found = append(found, s)
	}
	// list joins the values of a list, which has a line for each ("name.1", "name.2").
	list := func(name string, local bool) {
		one := servicereport.Setting{}
		for _, word := range order {
			if path.Ext(word) == "" || strings.TrimSuffix(word, path.Ext(word)) != name {
				continue
			}
			s := values[word]
			if one.Name == "" {
				one = s
				one.Name = name
			} else {
				one.Value += " " + s.Value
			}
		}
		if one.Name != "" {
			one.Value = strings.ToLower(one.Value)
			add(one, local)
		}
	}
	if messages {
		list(rabbitVersions, local)
		list(rabbitGroups, local)
	}
	if page.Value != "" {
		list(rabbitPageVersions, pageLocal)
	}
	library, version := erlangTLS(root)
	value := "ssl " + version
	lacks := version != "" && vercmp.Before(version, firstHybridSSL...)
	if version != "" && !lacks && cryptoLacksMLKEM(root, path.Dir(library)) {
		lacks = true
		value += ", with an OpenSSL older than 3.5"
	}
	if lacks && (messages || page.Value != "") {
		// A page or port that others can reach is enough to count.
		onlyLocal := (!messages || local) && (page.Value == "" || pageLocal)
		add(servicereport.Setting{File: library, Name: erlangLibrary, Value: value, Default: true}, onlyLocal)
	}
	return found
}

// rabbitListens says whether TLS is on for a port ("listeners.ssl.default = 5671"),
// and whether every such port takes connections from this machine only.
func rabbitListens(values effective, order []string, prefix string) (on, local bool) {
	local = true
	for _, word := range order {
		if !strings.HasPrefix(word, prefix) {
			continue
		}
		on = true
		// A port alone is on every address.
		host, _, err := net.SplitHostPort(values[word].Value)
		local = local && err == nil && host != "" && localOnly(host)
	}
	return on, on && local
}

// erlangTLS finds the folder and version of Erlang's TLS library. Both are "" if
// there is none, or several, as which of them runs is not known.
func erlangTLS(root string) (folder, version string) {
	found := []string{}
	for _, place := range erlangFolders {
		found = append(found, rootfs.Glob(root, place+"/ssl-*")...)
	}
	if len(found) != 1 {
		return "", ""
	}
	return found[0], strings.TrimPrefix(path.Base(found[0]), "ssl-")
}

// cryptoLacksMLKEM says whether Erlang's cryptography library, in the same folder
// as its TLS, was built without ML-KEM. It is false if that cannot be told.
func cryptoLacksMLKEM(root, libraries string) bool {
	found := rootfs.Glob(root, libraries+"/crypto-*/priv/lib/crypto.so")
	if len(found) != 1 {
		return false
	}
	contents, err := rootfs.ReadFile(root, found[0], regularfile.MaxProgram)
	return err == nil && len(contents) > 0 && !libfiles.CryptoHasMLKEM(contents)
}
