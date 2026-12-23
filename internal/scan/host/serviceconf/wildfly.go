package serviceconf

// WildFly's TLS port and the names in its keystore, from standalone.xml.
// The HTTPS listener names an SSL context (Elytron) or a security realm
// (the older way), which lead to a keystore file and its password:
//
//	<tls>
//	  <key-stores><key-store name="applicationKS">
//	    <credential-reference clear-text="secret"/>
//	    <implementation type="PKCS12"/>
//	    <file path="application.keystore" relative-to="jboss.server.config.dir"/>
//	  </key-store></key-stores>
//	  <key-managers><key-manager name="applicationKM" key-store="applicationKS"/></key-managers>
//	  <server-ssl-contexts><server-ssl-context name="applicationSSC" key-manager="applicationKM"/></server-ssl-contexts>
//	</tls>
//	<server name="default-server">
//	  <https-listener name="https" socket-binding="https" ssl-context="applicationSSC"/>
//	</server>
//	<socket-binding-group name="standard-sockets" port-offset="${jboss.socket.binding.port-offset:0}">
//	  <socket-binding name="https" port="${jboss.https.port:8443}"/>
//
// The older form has <security-realm><server-identities><ssl><keystore
// path= relative-to= keystore-password=/> in place of the Elytron parts.
//
// A password that is written in the file (clear-text, or keystore-password)
// opens the keystore, as in jetty.go; one held in a credential store, a
// vault or a masked string (MASK-...) cannot be read, and the keystore stays
// closed (a JKS keystore's certificates need no password, so its names are
// read all the same). Values written as ${property:default} take the
// default. Not read: a port given on the command line, a keystore with no
// file (generated at start), and a configuration other than standalone.xml.

import (
	"bytes"
	"encoding/xml"
	"path"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/util/xmltext"
)

// maxStandalone is the most of standalone.xml that is read.
const maxStandalone = 4 << 20

// WildFlyPorts reads the HTTPS listeners of the WildFly whose folder is
// home (its base folder or its home, inside root), with the names in the
// keystore of each. nil if there is no standalone.xml or no HTTPS listener.
func WildFlyPorts(root, home string) []WebPort {
	if home == "" {
		return nil
	}
	// The folder is the server's base folder, or the installation's, which
	// holds "standalone/configuration".
	for _, base := range []string{home, path.Join(home, "standalone")} {
		data, err := rootfs.ReadFile(root, path.Join(base, "configuration", "standalone.xml"), maxStandalone)
		if err == nil && data != nil {
			return wildFlyPorts(root, base, data)
		}
	}
	return nil
}

// wildFlyListener is one HTTPS listener and what leads from it to a keystore.
type wildFlyListener struct {
	binding, sslContext, realm string
}

// wildFlyStore is a keystore as standalone.xml describes it.
type wildFlyStore struct {
	file, relativeTo, password string
}

// wildFlyPorts reads the text of a standalone.xml, base being the server's
// base folder.
func wildFlyPorts(root, base string, data []byte) []WebPort {
	var (
		listeners []wildFlyListener
		stores    = map[string]wildFlyStore{} // Elytron key stores, and realms' keystores, by name
		managers  = map[string]string{}       // key manager -> key store
		contexts  = map[string]string{}       // SSL context -> key manager
		bindings  = map[string]int{}          // socket binding -> port
		fixed     = map[string]bool{}         // socket bindings that the offset does not move
		sites     = map[string][]string{}     // SNI context -> the host names it maps
		offset    int
		sni       string // the SNI context being read
		store     string // the key store or realm being read
	)
	decoder := xmltext.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	decoder.Entity = xml.HTMLEntity
	for {
		token, err := decoder.Token()
		if err != nil {
			break // what was read before a fault stands
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "key-store":
				store = attribute(element, "name")
			case "security-realm":
				store = "realm:" + attribute(element, "name")
			case "key-manager":
				managers[attribute(element, "name")] = attribute(element, "key-store")
			case "server-ssl-context":
				contexts[attribute(element, "name")] = attribute(element, "key-manager")
			case "server-ssl-sni-context":
				// It chooses another context by the name the client sends.
				sni = attribute(element, "name")
				contexts[sni] = contexts[attribute(element, "default-ssl-context")]
			case "sni-mapping":
				sites[sni] = append(sites[sni], sniHost(attribute(element, "host")))
			case "https-listener":
				listeners = append(listeners, wildFlyListener{
					binding: attribute(element, "socket-binding"), sslContext: attribute(element, "ssl-context"),
					realm: attribute(element, "security-realm")})
			case "socket-binding-group":
				offset, _ = strconv.Atoi(propertyDefault(attribute(element, "port-offset")))
			case "socket-binding":
				if port, err := strconv.Atoi(propertyDefault(attribute(element, "port"))); err == nil {
					bindings[attribute(element, "name")] = port
					fixed[attribute(element, "name")] = attribute(element, "fixed-port") == "true"
				}
			case "file": // inside a key-store
				if store != "" {
					s := stores[store]
					s.file, s.relativeTo = attribute(element, "path"), attribute(element, "relative-to")
					stores[store] = s
				}
			case "credential-reference": // the clear-text form only
				if store != "" {
					s := stores[store]
					s.password = attribute(element, "clear-text")
					stores[store] = s
				}
			case "keystore": // in a security realm's server identity
				if store != "" {
					stores[store] = wildFlyStore{
						file: attribute(element, "path"), relativeTo: attribute(element, "relative-to"),
						password: attribute(element, "keystore-password")}
				}
			}
		case xml.EndElement:
			if element.Name.Local == "key-store" || element.Name.Local == "security-realm" {
				store = ""
			}
		}
	}

	result := []WebPort{}
	for _, listener := range listeners {
		port, found := bindings[listener.binding]
		if !fixed[listener.binding] {
			port += offset
		}
		if !found || port < 1 || port > 65535 {
			continue
		}
		entry := WebPort{Port: port, Names: []string{}, Skipped: []string{}}
		key := "realm:" + listener.realm
		if listener.sslContext != "" {
			key = managers[contexts[listener.sslContext]]
		}
		if s, ok := stores[key]; ok && s.file != "" {
			if file := wildFlyFile(base, s); file != "" {
				var passwords []string
				if s.password != "" && !strings.HasPrefix(s.password, "MASK-") {
					passwords = append(passwords, propertyDefault(s.password))
				}
				entry.Add(keystoreNames(root, file, passwords))
			}
		}
		entry.Add(sites[listener.sslContext])
		result = append(result, entry)
	}
	return result
}

// wildFlyFile gives the path of a keystore as standalone.xml names it, with
// "relative-to" turned into a folder, or "" if it cannot be told.
func wildFlyFile(base string, s wildFlyStore) string {
	folders := map[string]string{
		"jboss.server.base.dir":   base,
		"jboss.server.config.dir": path.Join(base, "configuration"),
		"jboss.server.data.dir":   path.Join(base, "data"),
		"jboss.home.dir":          path.Dir(base), // the base is "<home>/standalone"
	}
	// The folder may be written in the path itself: "${jboss.home.dir}/x.p12".
	for name, folder := range folders {
		s.file = strings.ReplaceAll(s.file, "${"+name+"}", folder)
	}
	s.file = propertyDefault(s.file)
	switch {
	case s.file == "", strings.Contains(s.file, "${"):
		return ""
	case path.IsAbs(s.file):
		return path.Clean(s.file)
	case s.relativeTo == "":
		return ""
	case folders[s.relativeTo] != "":
		return path.Join(folders[s.relativeTo], s.file)
	case path.IsAbs(s.relativeTo):
		return path.Join(s.relativeTo, s.file)
	}
	return ""
}

// sniHost gives the host name of an SNI mapping, which is written as a regular
// expression: "shop\\.example\\.com" is that one name, and any other pattern is
// marked with "~", as nginx's are, so that it is said to be skipped.
func sniHost(pattern string) string {
	name := strings.ReplaceAll(pattern, `\.`, ".")
	if strings.ContainsAny(name, `\^$*+?()[]{}|`) {
		return "~" + pattern
	}
	return name
}

// propertyDefault turns "${name:default}" into "default", and leaves other
// text as it is.
func propertyDefault(text string) string {
	if !strings.HasPrefix(text, "${") || !strings.HasSuffix(text, "}") {
		return text
	}
	if _, value, found := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(text, "${"), "}"), ":"); found {
		return value
	}
	return ""
}
