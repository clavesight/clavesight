package main

import (
	"strings"
	"testing"
)

// TCP 443 and UDP 443 are two targets: HTTPS and QUIC (HTTP/3).
func TestNmapUDP443IsQUIC(t *testing.T) {
	xml := `<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>
		<port protocol="tcp" portid="443"><state state="open"/></port>
		<port protocol="udp" portid="443"><state state="open"/></port>
	</ports></host></nmaprun>`
	targets, err := parseNmapXML(strings.NewReader(xml), "test")
	if err != nil || len(targets) != 2 || targets[0].Protocol != "" || targets[1].Protocol != "quic" {
		t.Errorf("targets = %+v, %v", targets, err)
	}
}
