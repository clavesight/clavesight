package main

import (
	"strings"
	"testing"
)

func TestParseTargets(t *testing.T) {
	file := `# servers to scan
www.example.com 443
mail.example.com:587 protocol=smtp   # mail
192.0.2.10 443 sni=www.example.com

[2001:db8::1]:22
2001:db8::2 2222
10.0.0.5 443 site=london
`
	targets, err := parseTargets(strings.NewReader(file), "list.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []target{
		{Line: 2, Host: "www.example.com", Port: "443"},
		{Line: 3, Host: "mail.example.com", Port: "587", Protocol: "smtp"},
		{Line: 4, Host: "192.0.2.10", Port: "443", ServerName: "www.example.com"},
		{Line: 6, Host: "2001:db8::1", Port: "22"},
		{Line: 7, Host: "2001:db8::2", Port: "2222"},
		{Line: 8, Host: "10.0.0.5", Port: "443", Site: "london"},
	}
	if len(targets) != len(want) {
		t.Fatalf("got %+v", targets)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Errorf("target %d: got %+v, want %+v", i, targets[i], want[i])
		}
	}
	if name := targetName(targets[3]); name != "[2001:db8::1] port 22" {
		t.Errorf("targetName = %q", name)
	}
}

func TestParseTargetsMistakes(t *testing.T) {
	tests := map[string]string{
		"example.com":                 "line 1",
		"example.com 443 colour=blue": "unknown setting",
		"# nothing\n\n":               "no targets",
		"a.example 443\nb.example":    "line 2",
	}
	for file, want := range tests {
		_, err := parseTargets(strings.NewReader(file), "list.txt")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want one containing %q", file, err, want)
		}
	}
}

// nmapSample is nmap 7.95's XML output (cut down), with a UDP scan and an
// IPv6 host added: localhost given by name, a host with only a reverse-DNS
// name, a VPN gateway with IKE on UDP, and a host with nothing open.
const nmapSample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan initiated as: nmap -Pn -sS -sU -p T:22,443,8443,U:500,4500,53 -oX - ... -->
<nmaprun scanner="nmap" args="nmap ..." version="7.95" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="3" services="22,8443,9999"/>
<host><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames>
<hostname name="localhost" type="user"/>
<hostname name="localhost" type="PTR"/>
</hostnames>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="8443"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="https-alt" method="table" conf="3"/></port>
<port protocol="tcp" portid="9999"><state state="closed" reason="conn-refused" reason_ttl="0"/><service name="abyss" method="table" conf="3"/></port>
</ports>
</host>
<host><status state="up"/>
<address addr="127.0.0.2" addrtype="ipv4"/>
<hostnames><hostname name="dev" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="8443"><state state="filtered"/></port></ports>
</host>
<host><status state="up"/>
<address addr="192.0.2.7" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
<hostnames><hostname name="vpn.example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="udp" portid="53"><state state="open"/></port>
<port protocol="udp" portid="500"><state state="open|filtered"/></port>
<port protocol="udp" portid="4500"><state state="closed"/></port></ports>
</host>
<host><status state="up"/>
<address addr="2001:db8::5" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="22"><state state="open"/></port>
<port protocol="udp" portid="22"><state state="open"/></port></ports>
</host>
<host><status state="down"/><address addr="192.0.2.99" addrtype="ipv4"/></host>
<runstats><finished time="1796570030" exit="success"/><hosts up="4" down="1" total="5"/></runstats>
</nmaprun>
`

func TestReadNmapXML(t *testing.T) {
	// A byte order mark and blank lines first, as some tools write.
	targets, err := readTargetsFrom(strings.NewReader(byteOrderMark+"\n  \n"+nmapSample), "scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, target := range targets {
		got = append(got, targetName(target))
	}
	want := "localhost port 22, localhost port 8443, 127.0.0.2 port 443, vpn.example.com port 443, " +
		"vpn.example.com port 500, [2001:db8::5] port 22"
	if strings.Join(got, ", ") != want {
		t.Errorf("targets:\n got %s\nwant %s", strings.Join(got, ", "), want)
	}
}

func TestReadNmapXMLMistakes(t *testing.T) {
	stopped := nmapSample[:strings.Index(nmapSample, `<host><status state="up"/>
<address addr="192.0.2.7"`)+40] // nmap stopped part-way through a host
	tests := map[string]string{
		stopped:                    "ends early, after 2 host(s)",
		"<html><body>hello</body>": "not nmap's output",
		"<nmaprun><host><status state=\"up\"/><address addr=\"192.0.2.1\" addrtype=\"ipv4\"/></host></nmaprun>": "no open ports",
		"<nmaprun <<": "not nmap's output",
	}
	for input, want := range tests {
		_, err := readTargetsFrom(strings.NewReader(input), "scan.xml")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: got error %v, want one containing %q", input, err, want)
		}
	}
}

// TestReadTargetsList checks that a plain list is still recognised, with a
// byte order mark, and that line numbers count the blank lines at the top.
func TestReadTargetsList(t *testing.T) {
	targets, err := readTargetsFrom(strings.NewReader(byteOrderMark+"\n\nwww.example.com 443\n"), "list.txt")
	if err != nil || len(targets) != 1 || targets[0].Host != "www.example.com" || targets[0].Line != 3 {
		t.Errorf("got %+v, %v", targets, err)
	}
	_, err = readTargetsFrom(strings.NewReader("\n\nexample.com\n"), "list.txt")
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error %v, want one about line 3", err)
	}
}
