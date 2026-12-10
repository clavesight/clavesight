package main

// This file reads nmap's XML output as a targets list, so nmap can find
// the servers and clavesight can scan them, with no conversion step:
//
//	nmap -p 22,443,993,3389 -oX scan.xml 10.0.0.0/24
//	clavesight -targets scan.xml -output results.jsonl
//
// or, with no file in between ("-oX -" sends nmap's XML to its standard
// output, and "-targets -" reads clavesight's standard input):
//
//	nmap -p 22,443,993,3389 -oX - 10.0.0.0/24 | clavesight -targets - -output results.jsonl
//
// clavesight reads the whole of nmap's output before it starts scanning,
// so the scans begin when nmap has finished.
//
// What is taken from nmap's output:
//
//   - Only open ports. Closed and filtered ports are skipped.
//   - Every open TCP port. Of UDP ports, only 443 (QUIC, for HTTP/3), 1194
//     (OpenVPN) and 500 and 4500 (IKE, for IPsec
//     VPNs), which may be "open|filtered": an IKE server that ignores
//     strangers looks the same as a filtered port, and clavesight can
//     report on that itself. Other UDP services are not scanned by
//     clavesight.
//   - The host name given to nmap (for example vpn.example.com), if there
//     was one, so the TLS server name and certificate checks match.
//     Otherwise the IP address. The name nmap finds by reverse DNS is not
//     used: it is often a hosting provider's generic name.
//
// nmap's service names (from -sV) are not used: clavesight detects the
// protocol itself.
//
// The rest of nmap's output is ignored. Only these parts matter:
//
//	<nmaprun>
//	  <host>
//	    <address addr="192.0.2.10" addrtype="ipv4"/>
//	    <hostnames><hostname name="vpn.example.com" type="user"/></hostnames>
//	    <ports>
//	      <port protocol="tcp" portid="443"><state state="open"/></port>
//	    </ports>
//	  </host>
//	</nmaprun>

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"

	"github.com/clavesight/scanner"
)

// nmapHost is one <host> element of nmap's XML.
type nmapHost struct {
	Addresses []struct {
		Address string `xml:"addr,attr"`
		Type    string `xml:"addrtype,attr"` // ipv4, ipv6 or mac
	} `xml:"address"`
	HostNames []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"` // "user" (given to nmap) or "PTR" (reverse DNS)
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Protocol string `xml:"protocol,attr"` // tcp or udp
		Port     string `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"` // open, closed, filtered, open|filtered...
		} `xml:"state"`
	} `xml:"ports>port"`
}

// parseNmapXML reads nmap's XML output and returns a target for each open
// port (see the top of this file). name is where it came from, for error
// messages.
func parseNmapXML(reader io.Reader, name string) ([]target, error) {
	targets := []target{}
	seen := map[string]bool{} // the same host and port can appear twice (TCP and UDP)
	hosts := 0

	// Read one <host> at a time, so the rest of the document (scan
	// settings, timings, script output) never needs to be understood.
	decoder := xml.NewDecoder(reader)
	sawNmap := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if !sawNmap {
				return nil, fmt.Errorf("%s: not nmap's output (%v)", name, err)
			}
			return nil, fmt.Errorf("%s: nmap's output ends early, after %d host(s) (was nmap stopped?): %v", name, hosts, err)
		}
		start, isStart := token.(xml.StartElement)
		if !isStart {
			continue
		}
		switch start.Name.Local {
		case "nmaprun":
			sawNmap = true
		case "host":
			var host nmapHost
			if err := decoder.DecodeElement(&host, &start); err != nil {
				return nil, fmt.Errorf("%s: nmap's output ends early, after %d host(s) (was nmap stopped?): %v", name, hosts, err)
			}
			hosts++
			for _, t := range nmapTargets(host) {
				// (UDP 443 has a protocol of its own, so is not a repeat of TCP 443.)
				key := t.Host + " " + t.Port + " " + t.Protocol
				if !seen[key] {
					seen[key] = true
					targets = append(targets, t)
				}
			}
		}
	}

	if !sawNmap {
		return nil, fmt.Errorf("%s: XML, but not nmap's output (no <nmaprun> element)", name)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s: nmap found no open ports to scan (%d host(s) in its output)", name, hosts)
	}
	return targets, nil
}

// nmapTargets returns a target for each open port of one host.
func nmapTargets(host nmapHost) []target {
	// The name to scan: the host name given to nmap, else the IP address.
	address := ""
	for _, a := range host.Addresses {
		if a.Type == "ipv4" || a.Type == "ipv6" {
			address = a.Address
			break
		}
	}
	for _, h := range host.HostNames {
		if h.Type == "user" && h.Name != "" {
			address = h.Name
			break
		}
	}
	if address == "" {
		return nil
	}

	targets := []target{}
	for _, p := range host.Ports {
		state := p.State.State
		switch {
		case p.Protocol == "tcp" && state == "open":
		case p.Protocol == "udp" && (p.Port == "500" || p.Port == "4500" || p.Port == "1194" || p.Port == "443") && (state == "open" || state == "open|filtered"):
		default:
			continue // closed, filtered, or a UDP service clavesight does not scan
		}
		t := target{Host: address, Port: p.Port}
		if p.Protocol == "udp" && p.Port == "443" {
			t.Protocol = scanner.ProtocolQUIC // HTTP/3
		}
		targets = append(targets, t)
	}
	return targets
}
