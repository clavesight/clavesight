package serviceconf

// Tomcat's TLS ports and the host names they answer to, from conf/server.xml:
//
//	<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
//	    <SSLHostConfig hostName="shop.example.com" protocols="TLSv1.3">
//	        <Certificate certificateKeystoreFile="conf/shop.p12" />
//	    </SSLHostConfig>
//	</Connector>
//
// Tomcat picks the SSLHostConfig by the name the client sends, so each
// hostName is a site. A Connector with no SSLEnabled="true" is plain HTTP
// (behind a proxy, even when it says secure="true", which only says what the
// proxy does).
//
// The folder is the one Tomcat was started with (catalina.base), found from
// its command line. Not read: values set from system properties
// (port="${https.port}"), and Tomcat's embedded form in Spring Boot.
//
// A keystore a Certificate names (certificateKeystoreFile, or the older
// keystoreFile on the Connector) gives its certificates' names too. The
// password written beside it (certificateKeystorePassword,
// certificateKeyPassword or keystorePass) opens that keystore, as in
// jetty.go; it is not kept. A password given as ${property} is not known, so
// that keystore stays closed. A PEM certificate (certificateFile, or the older
// SSLCertificateFile on the Connector) gives its names as well.

import (
	"bytes"
	"encoding/xml"
	"path"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/util/xmltext"
)

// maxServerXML is the most of server.xml that is read.
const maxServerXML = 1 << 20

// TomcatPorts reads the TLS connectors of the Tomcat whose folder is home
// (inside root), with the names of their sites. nil if there is no
// server.xml there.
func TomcatPorts(root, home string) []WebPort {
	if home == "" {
		return nil
	}
	data, err := rootfs.ReadFile(root, path.Join(home, "conf", "server.xml"), maxServerXML)
	if err != nil || data == nil {
		return nil
	}
	return tomcatPorts(root, home, data)
}

// tomcatPorts reads the text of a server.xml; the keystores it names are
// opened from root, a relative name being under home.
func tomcatPorts(root, home string, data []byte) []WebPort {
	decoder := xmltext.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false // server.xml may use entities of its own
	decoder.Entity = xml.HTMLEntity
	result := []WebPort{}
	var current *WebPort
	offset := 0 // what the Server adds to each port
	for {
		token, err := decoder.Token()
		if err != nil {
			return result // the end, or a fault: what was read before it stands
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "Server":
				offset, _ = strconv.Atoi(attribute(element, "portOffset"))
			case "Connector":
				current = nil
				port, err := strconv.Atoi(attribute(element, "port"))
				port += offset
				if err == nil && port > 0 && port < 65536 && strings.EqualFold(attribute(element, "SSLEnabled"), "true") {
					result = append(result, WebPort{Port: port, Names: []string{}, Skipped: []string{}})
					current = &result[len(result)-1]
					// The older way: the keystore is set on the Connector.
					current.Add(tomcatKeystore(root, home, attribute(element, "keystoreFile"),
						attribute(element, "keystorePass"), attribute(element, "keyPass")))
					current.Add(tomcatPEM(root, home, attribute(element, "SSLCertificateFile")))
				}
			case "Certificate", "SSLHostConfig":
				// An SSLHostConfig may name its one certificate itself.
				if current == nil {
					break
				}
				if name := attribute(element, "hostName"); name != "" && name != "_default_" {
					current.Add([]string{name})
				}
				current.Add(tomcatKeystore(root, home, attribute(element, "certificateKeystoreFile"),
					attribute(element, "certificateKeystorePassword"), attribute(element, "certificateKeyPassword")))
				current.Add(tomcatPEM(root, home, attribute(element, "certificateFile")))
			}
		case xml.EndElement:
			if element.Name.Local == "Connector" {
				current = nil
			}
		}
	}
}

// attribute gives an element's attribute, "" if it has none.
func attribute(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// tomcatKeystore gives the names in the keystore a Certificate or Connector
// names, nil if it names none. The two passwords are the ones written for
// it; one given as ${property} is left out.
func tomcatKeystore(root, home, file, storePassword, keyPassword string) []string {
	if file = tomcatFile(home, file); file == "" {
		return nil
	}
	var passwords []string
	for _, password := range []string{storePassword, keyPassword} {
		if password != "" && !strings.Contains(password, "${") && !contains(passwords, password) {
			passwords = append(passwords, password)
		}
	}
	return keystoreNames(root, file, passwords)
}

// tomcatPEM gives the names in the PEM certificate a Certificate or Connector
// names, nil if it names none.
func tomcatPEM(root, home, file string) []string {
	if file = tomcatFile(home, file); file == "" {
		return nil
	}
	return pemFileNames(root, file)
}

// tomcatFile gives the path of a file as server.xml names it, "" if it names
// none or it cannot be told.
func tomcatFile(home, file string) string {
	file = strings.TrimPrefix(strings.TrimSpace(file), "file:")
	// Usually the same folder, and the one that is known.
	file = strings.NewReplacer("${catalina.base}", home, "${catalina.home}", home).Replace(file)
	if file == "" || strings.Contains(file, "${") {
		return ""
	}
	if !path.IsAbs(file) {
		file = path.Join(home, file)
	}
	return file
}
