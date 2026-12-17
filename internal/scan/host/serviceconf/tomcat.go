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

import (
	"bytes"
	"encoding/xml"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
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
	return tomcatPorts(data)
}

// tomcatPorts reads the text of a server.xml.
func tomcatPorts(data []byte) []WebPort {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false // server.xml may use entities of its own
	decoder.Entity = xml.HTMLEntity
	result := []WebPort{}
	var current *WebPort
	for {
		token, err := decoder.Token()
		if err != nil {
			if err != io.EOF {
				return result // what was read before the fault stands
			}
			return result
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "Connector":
				current = nil
				port, err := strconv.Atoi(attribute(element, "port"))
				if err == nil && port > 0 && port < 65536 && strings.EqualFold(attribute(element, "SSLEnabled"), "true") {
					result = append(result, WebPort{Port: port, Names: []string{}, Skipped: []string{}})
					current = &result[len(result)-1]
				}
			case "SSLHostConfig":
				if current != nil {
					if name := attribute(element, "hostName"); name != "" && name != "_default_" {
						current.Add([]string{name})
					}
				}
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
