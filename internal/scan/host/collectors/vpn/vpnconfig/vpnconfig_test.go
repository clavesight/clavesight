package vpnconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// write makes a file under root, with its folders.
func write(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSwanctl checks connections, versions, includes and templates.
func TestSwanctl(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/swanctl/swanctl.conf", `# main file
connections {
    template { # it says no version, so both
        proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768
    }
}
include conf.d/*.conf
secrets {
    ike-1 { secret = "not read" }
}
`)
	write(t, root, "/etc/swanctl/conf.d/b.conf", `connections {
    site-b : connections.template {
        version = 2
        remote_addrs = 192.0.2.1
        children {
            net {
                esp_proposals = aes256gcm16-ecp256 # a comment
            }
        }
    }
    old-peer { version = 1 }
    both {
        version = 0
        proposals = "aes128-sha256-modp2048"
    }
}
`)
	result := ReadSwanctl(root, "/etc/swanctl/swanctl.conf")
	if result == nil {
		t.Fatal("not read")
	}
	got := map[string]IKEConnection{}
	for _, c := range result.Connections {
		got[c.Name] = c
	}
	if len(got) != 4 {
		t.Fatalf("connections %v", result.Connections)
	}
	siteB := got["site-b"]
	if siteB.Proposals != "aes256gcm16-prfsha384-ecp256-ke1_mlkem768" || siteB.ProposalsFile != "/etc/swanctl/swanctl.conf" || siteB.File != "/etc/swanctl/conf.d/b.conf" {
		t.Errorf("site-b: %+v", siteB)
	}
	if !reflect.DeepEqual(siteB.ESPProposals, []string{"aes256gcm16-ecp256"}) || siteB.IKEVersion != "IKEv2" {
		t.Errorf("site-b: %+v", siteB)
	}
	if got["template"].IKEVersion != "IKEv1 or IKEv2" {
		t.Errorf("no version: %+v", got["template"])
	}
	if got["old-peer"].IKEVersion != "IKEv1" || got["old-peer"].Proposals != "" {
		t.Errorf("old-peer: %+v", got["old-peer"])
	}
	if got["both"].IKEVersion != "IKEv1 or IKEv2" || got["both"].Proposals != "aes128-sha256-modp2048" {
		t.Errorf("both: %+v", got["both"])
	}
	if ReadSwanctl(root, "/etc/none/swanctl.conf") != nil {
		t.Error("a missing file gave a result")
	}
}

// TestIPsecConf checks Libreswan's file with Red Hat's crypto policy
// include, also=, auto=ignore and IKE versions, and strongSwan's "!".
func TestIPsecConf(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ipsec.conf", `config setup
	logfile=/var/log/pluto.log
include /etc/crypto-policies/back-ends/libreswan.config
include /etc/ipsec.d/*.conf
`)
	write(t, root, "/etc/crypto-policies/back-ends/libreswan.config", `conn %default
	ike=aes_gcm256-sha2_512+sha2_256-dh19+dh14
	esp=aes_gcm256
`)
	write(t, root, "/etc/ipsec.d/vpn.conf", `conn common
	auto=ignore
	ike=aes_gcm256-sha2_256-dh19;addke1=ml_kem_768

conn pq
	also=common
	auto=start

conn policy
	right=192.0.2.2

conn legacy
	keyexchange=ikev1
`)
	result := ReadIPsecConf(root, "/etc/ipsec.conf", "Libreswan")
	got := map[string]IKEConnection{}
	for _, c := range result.Connections {
		got[c.Name] = c
	}
	if _, ignored := got["common"]; ignored || len(got) != 3 {
		t.Fatalf("connections %+v", result.Connections)
	}
	if pq := got["pq"]; pq.Proposals != "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768" || !pq.Parsed[0].RequiresMLKEM() || pq.ProposalsFile != "/etc/ipsec.d/vpn.conf" {
		t.Errorf("pq: %+v", pq)
	}
	if p := got["policy"]; p.ProposalsFile != "/etc/crypto-policies/back-ends/libreswan.config" || p.IKEVersion != "IKEv2" || len(p.ESPProposals) != 1 {
		t.Errorf("policy: %+v", p)
	}
	if got["legacy"].IKEVersion != "IKEv1" {
		t.Errorf("legacy: %+v", got["legacy"])
	}

	write(t, root, "/etc/strongswan/ipsec.conf", `conn strict
	keyexchange=ikev2
	ike=aes256-sha256-ecp256-ke1_mlkem768!
conn loose
	ike=aes256-sha256-ecp256-ke1_mlkem768
`)
	result = ReadIPsecConf(root, "/etc/strongswan/ipsec.conf", "strongSwan")
	if len(result.Connections) != 2 {
		t.Fatalf("connections %+v", result.Connections)
	}
	strict, loose := result.Connections[0], result.Connections[1]
	if strict.AddsDefault || strict.IKEVersion != "IKEv2" || !strict.Parsed[0].RequiresMLKEM() {
		t.Errorf("strict: %+v", strict)
	}
	if !loose.AddsDefault || loose.IKEVersion != "IKEv1 or IKEv2" {
		t.Errorf("loose: %+v", loose)
	}
}

// TestWireGuard checks the three kinds of file.
func TestWireGuard(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/wireguard/wg0.conf", `[Interface]
PrivateKey = cHJpdmF0ZQ==
[Peer]
PublicKey = cGVlcjE=
PresharedKey = c2VjcmV0
[Peer]
PublicKey = cGVlcjI=
`)
	write(t, root, "/etc/systemd/network/30-wg1.netdev", `[NetDev]
Name=wg1
Kind=wireguard
[WireGuardPeer]
PublicKey=cGVlcg==
PresharedKeyFile=/etc/systemd/network/wg1.psk
`)
	write(t, root, "/etc/systemd/network/10-bridge.netdev", "[NetDev]\nName=br0\nKind=bridge\n")
	write(t, root, "/etc/NetworkManager/system-connections/office.nmconnection", `[connection]
id=Office
type=wireguard
[wireguard-peer.cGVlcg==]
preshared-key-flags=1
`)
	result := ReadWireGuard(root)
	want := []WireGuardTunnel{
		{Name: "wg0", File: "/etc/wireguard/wg0.conf", Source: "wg-quick", Peers: 2, WithPresharedKey: 1},
		{Name: "wg1", File: "/etc/systemd/network/30-wg1.netdev", Source: "systemd-networkd", Peers: 1, WithPresharedKey: 1},
		{Name: "Office", File: "/etc/NetworkManager/system-connections/office.nmconnection", Source: "NetworkManager", Peers: 1, PresharedKeyUnknown: 1},
	}
	if !reflect.DeepEqual(result.Tunnels, want) {
		t.Errorf("tunnels\n%+v\nwant\n%+v", result.Tunnels, want)
	}
}
