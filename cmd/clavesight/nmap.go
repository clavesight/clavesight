package main

// This file reads nmap's XML output (nmap -oX). It does not scan anything:
// clavesight no longer scans from nmap's output directly. "clavesight
// nmap-to-list" (nmapcmd.go) turns it into a plain list of targets, which
// the person reviews and then scans with --targets. That puts a person
// between "nmap found it open" and "clavesight probes it", and gives them
// the exact scope of the scan to read, edit and keep.
//
// What is taken from nmap's output:
//
//   - Only open ports. Closed and filtered ports are skipped.
//   - Every open TCP port. Of UDP ports, only 443 (QUIC, for HTTP/3; if
//     QUIC does not answer, the scan tries DTLS there too), 1194
//     (OpenVPN) and 500 and 4500 (IKE, for IPsec VPNs), which may be
//     "open|filtered": an IKE server that ignores strangers looks the same
//     as a filtered port, and clavesight can report on that itself. Other
//     UDP services are not scanned by clavesight.
//   - The host name given to nmap (for example vpn.example.com), if there
//     was one, so the TLS server name and certificate checks match.
//     Otherwise the IP address. The name nmap finds by reverse DNS is not
//     used: it is often a hosting provider's generic name.
//   - The service name nmap guessed (-sV), if any. It is a hint for the
//     person reviewing the list, and a reason to leave a port out (see
//     risky.go). It is never used to choose the protocol: clavesight
//     detects the protocol itself.
//
// The rest of nmap's output is ignored. Only these parts matter:
//
//	<nmaprun>
//	  <host>
//	    <address addr="192.0.2.10" addrtype="ipv4"/>
//	    <hostnames><hostname name="vpn.example.com" type="user"/></hostnames>
//	    <ports>
//	      <port protocol="tcp" portid="443">
//	        <state state="open"/><service name="https"/>
//	      </port>
//	    </ports>
//	  </host>
//	</nmaprun>

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"

	"github.com/clavesight/clavesight/internal/util/textfile"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// nmapEntry is one open port found by nmap.
type nmapEntry struct {
	Host      string // the name given to nmap, else the IP address
	Port      string
	Transport string // "tcp" or "udp"
	Service   string // nmap's guess at the service (-sV), or ""
}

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
		Service struct {
			Name string `xml:"name,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

// parseNmapXML reads nmap's XML output and returns an entry for each open
// port worth scanning (see the top of this file). name is where it came
// from, for error messages.
func parseNmapXML(reader io.Reader, name string) ([]nmapEntry, error) {
	entries := []nmapEntry{}
	seen := map[string]bool{} // the same host and port can appear twice (TCP and UDP)
	hosts := 0

	// Read one <host> at a time, so the rest of the document (scan
	// settings, timings, script output) never needs to be understood.
	decoder := xml.NewDecoder(textfile.Reader(reader)) // PowerShell may have saved it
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
			return nil, fmt.Errorf("%s: nmap's output ends early, after %s (was nmap stopped?): %v", name, wording.Count(hosts, "host"), err)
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
				return nil, fmt.Errorf("%s: nmap's output ends early, after %s (was nmap stopped?): %v", name, wording.Count(hosts, "host"), err)
			}
			hosts++
			for _, entry := range nmapEntries(host) {
				// (TCP 443 and UDP 443 are different: HTTPS and QUIC.)
				key := entry.Host + " " + entry.Port + " " + entry.Transport
				if !seen[key] {
					seen[key] = true
					entries = append(entries, entry)
				}
			}
		}
	}

	if !sawNmap {
		return nil, fmt.Errorf("%s: XML, but not nmap's output (no <nmaprun> element)", name)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: nmap found no open ports to scan (%s in its output)", name, wording.Count(hosts, "host"))
	}
	return entries, nil
}

// nmapEntries returns an entry for each open port of one host that
// clavesight can scan.
func nmapEntries(host nmapHost) []nmapEntry {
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

	entries := []nmapEntry{}
	for _, p := range host.Ports {
		state := p.State.State
		switch {
		case p.Protocol == "tcp" && state == "open":
		case p.Protocol == "udp" && (p.Port == "500" || p.Port == "4500" || p.Port == "1194" || p.Port == "443") && (state == "open" || state == "open|filtered"):
		default:
			continue // closed, filtered, or a UDP service clavesight does not scan
		}
		entries = append(entries, nmapEntry{Host: address, Port: p.Port, Transport: p.Protocol, Service: p.Service.Name})
	}
	return entries
}
