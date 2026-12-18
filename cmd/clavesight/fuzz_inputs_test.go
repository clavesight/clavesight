package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// FuzzNmapToList: whatever nmap's file holds, converting it does not panic,
// and the list made from it can always be read back as a targets list.
func FuzzNmapToList(f *testing.F) {
	f.Add([]byte(`<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="vpn.example.com" type="user"/></hostnames>` +
		`<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>` +
		`<port protocol="udp" portid="443"><state state="open|filtered"/></port></ports></host></nmaprun>`))
	f.Add([]byte(`<nmaprun><host><address addr="2001:db8::1" addrtype="ipv6"/><ports><port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect&#10;x"/></port></ports></host></nmaprun>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseNmapXML(bytes.NewReader(data), "scan.xml")
		if err != nil {
			return
		}
		list := convertNmap(entries, "scan.xml", time.Unix(0, 0))
		if list.Written == 0 {
			return
		}
		if _, err := parseTargets(strings.NewReader(list.Text), "list"); err != nil {
			t.Errorf("the list cannot be read back: %v\n%s", err, list.Text)
		}
	})
}

func FuzzTargets(f *testing.F) {
	f.Add("example.com 443 sni=www.example.com site=london\n[2001:db8::1]:22 # comment\n")
	f.Add(`host 1194 protocol=openvpn openvpn-key="C:\a b\ta.key" timeout=3s`)
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = parseTargets(strings.NewReader(text), "list")
	})
}
