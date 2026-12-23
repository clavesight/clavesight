package vpnconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
)

// TestIPsecConfDetails: how Libreswan 5.4.2 reads its file, as "ipsec
// readwriteconf" showed (December 2026).
func TestIPsecConfDetails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ipsec.conf", `version 2
include more/*.conf
include /etc/missing/*.conf
include
conn %default
  also=base # %default may copy as well
  esp="aes_gcm256"
conn base
	ike=aes-sha2-dh14
conn algorithms
	ike=aes_gcm256-sha2_256-dh19;addke1=ml_kem_768
conn address
	left=192.0.2.1
conn two-also
	also=address
	also=algorithms
	auto=add
conn capitals
	KeyExchange=IKEv1
	ALSO=algorithms
	auto=add
conn off
	auto=Ignore
conn wins # what a connection says itself comes first
	also=algorithms
	ike=aes-sha2-dh20
	auto=start
conn round
	also=round-again
conn round-again
	also=round
	auto=add
conn plain
	right=192.0.2.9
	not a setting
config setup
	ike=not-a-connection
conn twice
	ike=aes-sha2-dh21
conn twice
	ike=aes-sha2-dh14
conn
	ike=no-name
`)
	write(t, root, "/etc/more/b.conf", "conn from-b\n\tauto=add\n")
	write(t, root, "/etc/more/a.conf", "conn from-a\n\tauto=add\n")
	const post, base = "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768", "aes-sha2-dh14"
	want := []struct{ name, version, proposals string }{
		{"from-a", "IKEv2", base}, {"from-b", "IKEv2", base},
		{"two-also", "IKEv2", post}, {"capitals", "IKEv1", post}, {"wins", "IKEv2", "aes-sha2-dh20"},
		{"round", "IKEv2", base}, // it copies auto= as well
		{"round-again", "IKEv2", base}, {"plain", "IKEv2", base}, {"twice", "IKEv2", "aes-sha2-dh21"},
	}
	result := ReadIPsecConf(root, "/etc/ipsec.conf", "Libreswan")
	names := []string{}
	for _, c := range result.Connections {
		names = append(names, c.Name)
	}
	if len(names) != len(want) {
		t.Fatalf("connections %q", names)
	}
	for i, w := range want {
		got := result.Connections[i]
		if got.Name != w.name || got.IKEVersion != w.version || got.Proposals != w.proposals || got.AddsDefault || !slices.Equal(got.ESPProposals, []string{"aes_gcm256"}) {
			t.Errorf("%d: %+v, want %+v", i, got, w)
		}
	}
	if len(result.NotRead) != 0 {
		t.Errorf("not read: %q", result.NotRead)
	}
	if ReadIPsecConf(root, "/etc/none", "Libreswan") != nil {
		t.Error("a missing file gave a result")
	}
}

// TestDefaultInTwoFiles: conn %default may carry on in another file, and what
// was said first stands.
func TestDefaultInTwoFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ipsec.conf", "include /etc/policy\nconn %default\n    ike=second\n    esp=ours\n    esp=ours-later\nconn a\n    auto=add\n")
	write(t, root, "/etc/policy", "conn %default\n    ike=first\n")
	got := ReadIPsecConf(root, "/etc/ipsec.conf", "strongSwan").Connections
	if len(got) != 1 || got[0].Proposals != "first" || got[0].ProposalsFile != "/etc/policy" || got[0].ESPProposals[0] != "ours-later" || !got[0].AddsDefault {
		t.Errorf("%+v", got)
	}
}

func TestIPsecVersions(t *testing.T) {
	for _, c := range []struct{ software, setting, want string }{
		{"Libreswan", "", "IKEv2"}, {"Libreswan", "keyexchange=ikev1", "IKEv1"}, {"Libreswan", "keyexchange=ikev2", "IKEv2"},
		{"Libreswan", "ikev2=no", "IKEv1"}, {"Libreswan", "ikev2=never", "IKEv1"}, {"Libreswan", "ikev2=insist", "IKEv2"},
		{"Libreswan", "ikev2=permit", "IKEv1 or IKEv2"}, {"Libreswan", "ikev2=propose", "IKEv1 or IKEv2"},
		{"strongSwan", "", "IKEv1 or IKEv2"}, {"strongSwan", "keyexchange=ike", "IKEv1 or IKEv2"},
		{"strongSwan", "keyexchange=ikev1", "IKEv1"}, {"strongSwan", "keyexchange=ikev2", "IKEv2"},
	} {
		root := t.TempDir()
		write(t, root, "/ipsec.conf", "conn a\n    auto=add\n    "+c.setting+"\n")
		got := ReadIPsecConf(root, "/ipsec.conf", c.software).Connections[0]
		if got.IKEVersion != c.want || got.AddsDefault || got.ESPProposals != nil {
			t.Errorf("%s %q: %+v, want %s", c.software, c.setting, got, c.want)
		}
	}
}

// TestSwanctlDetails: sections on one line, quotes, templates of templates and
// ones that go round, and a brace too many.
func TestSwanctlDetails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/s/swanctl.conf", `}
include	more/*.conf
include /s/missing/*.conf
nonsense
connections {
  one { version = 2 }  two { proposals = "a#b}c" }
  three : connections.missing, connections.empty, connections.four {
    children { net { } other { esp_proposals = x } }
  }
  four : connections.five { version = 1 }
  five : connections.four { proposals = aes256-sha256-mlkem768
  }
  empty { proposals =
  }
  round : connections.round { }
}
`)
	write(t, root, "/s/more/b.conf", "connections { shared { version = 2 } }\n")
	write(t, root, "/s/more/a.conf", "connections { shared { version = 1\n proposals = default } }\n")
	want := []struct{ name, file, version, proposals string }{
		{"shared", "/s/more/a.conf", "IKEv2", "default"},
		{"one", "/s/swanctl.conf", "IKEv2", ""}, {"two", "/s/swanctl.conf", "IKEv1 or IKEv2", "a#b}c"},
		{"three", "/s/swanctl.conf", "IKEv1", "aes256-sha256-mlkem768"}, {"four", "/s/swanctl.conf", "IKEv1", "aes256-sha256-mlkem768"},
		{"five", "/s/swanctl.conf", "IKEv1", "aes256-sha256-mlkem768"}, {"empty", "/s/swanctl.conf", "IKEv1 or IKEv2", ""}, {"round", "/s/swanctl.conf", "IKEv1 or IKEv2", ""},
	}
	result := ReadSwanctl(root, "/s/swanctl.conf")
	if len(result.Connections) != len(want) || len(result.NotRead) != 0 {
		t.Fatalf("%+v", result)
	}
	for i, w := range want {
		if got := result.Connections[i]; got.Name != w.name || got.File != w.file || got.IKEVersion != w.version || got.Proposals != w.proposals {
			t.Errorf("%d: %+v, want %+v", i, got, w)
		}
	}
	if three := result.Connections[3]; !slices.Equal(three.ESPProposals, []string{"x"}) || !three.Parsed[0].RequiresMLKEM() {
		t.Errorf("three: %+v", three)
	}
}

// TestVPNFilesNotRead: a file or folder that is there but cannot be read is
// named. (A folder in a file's place cannot be read, whoever runs the test.)
func TestVPNFilesNotRead(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/s/hidden/file", "")
	write(t, root, "/s/a-file", "")
	folder, want := "", []string{"/s/hidden"}
	if runtime.GOOS != "windows" { // it calls a file in a folder's place "not found"
		folder, want = "include /s/a-file/*\n", []string{"/s/hidden", "/s/a-file"}
	}
	write(t, root, "/s/main", "include /s/hidden\n"+folder)
	if got := ReadIPsecConf(root, "/s/main", "Libreswan").NotRead; !slices.Equal(got, want) {
		t.Errorf("ipsec.conf: %q", got)
	}
	if got := ReadSwanctl(root, "/s/main").NotRead; !slices.Equal(got, want) {
		t.Errorf("swanctl.conf: %q", got)
	}
	// A file that includes itself comes to an end.
	write(t, root, "/s/loop", "include /s/loop\nconn a\n    auto=add\nconnections { b { } }\n")
	if got := ReadIPsecConf(root, "/s/loop", "Libreswan").Connections; len(got) != 1 {
		t.Errorf("ipsec.conf loop: %+v", got)
	}
	if got := ReadSwanctl(root, "/s/loop").Connections; len(got) != 1 {
		t.Errorf("swanctl.conf loop: %+v", got)
	}
}

// TestWireGuardFiles: the details of the three kinds of file. That a comment
// may follow [Peer], and that a key of zeros is none, was seen with "wg" on
// FreeBSD 15.1 (December 2026).
func TestWireGuardFiles(t *testing.T) {
	const key = "AgECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	root := t.TempDir()
	write(t, root, "/etc/wireguard/b.conf", "stray = 1\n[Interface]\n[Peer] # laptop\nPresharedKey = "+key+" # ours\n[Peer]#phone\nPresharedKey = # none yet\n#[Peer]\n[peer]\npresharedkey="+noKey+"\n")
	write(t, root, "/etc/wireguard/a.conf", "[Interface]\n")
	write(t, root, "/etc/wireguard/notes.txt", "[Peer]\n")
	write(t, root, "/etc/wireguard/folder.conf/file", "")
	write(t, root, "/usr/local/etc/wireguard/bsd.conf", "[Peer]\n")

	write(t, root, "/etc/systemd/network/wg.netdev", "; a comment\n# another\n[NetDev]\nKind=WireGuard\n[Other]\nPresharedKey=x\n[WireGuardPeer]\nPresharedKey=x\n[WireGuardPeer]\nPresharedKeyFile=/x\n[WireGuardPeer]\n")
	write(t, root, "/run/systemd/network/wg.netdev", "[NetDev]\nKind=wireguard\nName=replaced\n")
	write(t, root, "/usr/local/lib/systemd/network/local.netdev", "[NetDev]\nKind=wireguard\n")
	write(t, root, "/etc/systemd/network/hidden.netdev/file", "")

	const nm = "/NetworkManager/system-connections/"
	write(t, root, "/etc"+nm+"office.nmconnection", "[connection]\ntype=wireguard\n[wireguard]\n[wireguard-peer.a]\npreshared-key=#x\n[wireguard-peer.b]\npreshared-key-flags=2\n[wireguard-peer.c]\npreshared-key-flags=4\n[wireguard-peer.d]\n")
	write(t, root, "/run"+nm+"office.nmconnection", "[connection]\ntype=wireguard\nid=replaced\n")
	write(t, root, "/run"+nm+"netplan.nmconnection", "[connection]\ntype=wireguard\nid=netplan\n")
	write(t, root, "/etc"+nm+"card.nmconnection", "[connection]\ntype=ethernet\n[wireguard-peer.a]\n")
	write(t, root, "/etc"+nm+"hidden.nmconnection/file", "")

	want := []WireGuardTunnel{
		{Name: "a", File: "/etc/wireguard/a.conf", Source: "wg-quick"},
		{Name: "b", File: "/etc/wireguard/b.conf", Source: "wg-quick", Peers: 3, WithPresharedKey: 1},
		{Name: "bsd", File: "/usr/local/etc/wireguard/bsd.conf", Source: "wg-quick", Peers: 1},
		{Name: "wg", File: "/etc/systemd/network/wg.netdev", Source: "systemd-networkd", Peers: 3, WithPresharedKey: 2},
		{Name: "local", File: "/usr/local/lib/systemd/network/local.netdev", Source: "systemd-networkd"},
		{Name: "office", File: "/etc" + nm + "office.nmconnection", Source: "NetworkManager", Peers: 4, WithPresharedKey: 1, PresharedKeyUnknown: 1},
		{Name: "netplan", File: "/run" + nm + "netplan.nmconnection", Source: "NetworkManager"},
	}
	result := ReadWireGuard(root)
	if !reflect.DeepEqual(result.Tunnels, want) {
		t.Errorf("got  %+v\nwant %+v", result.Tunnels, want)
	}
	if len(result.NotRead) != 0 {
		t.Errorf("not read: %q", result.NotRead)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// A folder that cannot be listed is named.
	root = t.TempDir()
	write(t, root, "/etc/wireguard", "a file")
	if got := ReadWireGuard(root).NotRead; !slices.Equal(got, []string{"/etc/wireguard"}) {
		t.Errorf("the folder: %q", got)
	}
}

// TestProposalWords: the parts of a proposal that are easy to misread.
func TestProposalWords(t *testing.T) {
	mlkem := func(id int) bool { return IsMLKEM(id) }
	for _, c := range []struct {
		software, value                       string
		count                                 int
		requires, first, prefers, onlyDefault bool // of the first proposal
	}{
		{"strongSwan", " AES256-SHA256-MLKEM768 , ", 1, true, true, true, false},
		{"strongSwan", "default!", 1, false, false, false, true},
		{"strongSwan", "aes256-sha256-x25519-ke2_mlkem768", 1, true, false, true, false},
		{"strongSwan", "aes256-sha256-x25519-ke1_none-ke1_mlkem768", 1, false, false, false, false},
		{"strongSwan", "aes256-sha256", 1, false, false, false, false},
		{"Libreswan", ", AES-SHA2-ML_KEM_768,", 1, true, true, true, false},
		{"Libreswan", "aes-sha2;ke=ml_kem_768", 1, true, true, true, false},
		{"Libreswan", "aes-sha2-dh19;addke0=ml_kem_768;addke8=ml_kem_768;addkeX=ml_kem_768;x=ml_kem_768", 1, false, false, false, false},
		{"Libreswan", "aes-sha2-dh19;addke7=ml_kem_768", 1, true, false, true, false},
		{"Libreswan", "aes-sha2-dh19;sha1", 1, false, false, false, false},
	} {
		got := ParseProposals(c.software, c.value)
		if len(got) != c.count {
			t.Errorf("%s %q: %+v", c.software, c.value, got)
			continue
		}
		p := got[0]
		if p.RequiresMLKEM() != c.requires || p.RequiresMLKEMFirst() != c.first || p.Prefers(mlkem) != c.prefers || p.Default != c.onlyDefault {
			t.Errorf("%s %q: requires %v, first %v, prefers %v: %+v", c.software, c.value, p.RequiresMLKEM(), p.RequiresMLKEMFirst(), p.Prefers(mlkem), p)
		}
	}
	if got := ParseLibreswan("aes-sha2-dh19;sha1")[0].KeyExchange; !slices.Equal(got, []string{"dh19"}) {
		t.Errorf("a word that is no key exchange replaced it: %q", got)
	}
	// strongSwan's own proposal, whatever is said beside it, asks for none.
	if p := (Proposal{Default: true, KeyExchange: []string{"mlkem768"}}); p.RequiresMLKEM() || p.RequiresMLKEMFirst() {
		t.Error("the default proposal requires ML-KEM")
	}
}

// TestTunnelsOnlyRootMayRead: a file that this user may not read is named, and
// NetworkManager's, which may be about anything, are counted.
func TestTunnelsOnlyRootMayRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("every file can be read here")
	}
	root := t.TempDir()
	for _, path := range []string{"/etc/wireguard/wg0.conf", "/etc/systemd/network/wg1.netdev",
		"/etc/NetworkManager/system-connections/a.nmconnection", "/etc/NetworkManager/system-connections/b.nmconnection"} {
		write(t, root, path, "[Peer]\n")
		if err := os.Chmod(filepath.Join(root, path), 0); err != nil {
			t.Fatal(err)
		}
	}
	got := ReadWireGuard(root)
	if len(got.Tunnels) != 0 || got.NetworkManagerNotRead != 2 || !slices.Equal(got.NotRead, []string{"/etc/wireguard/wg0.conf", "/etc/systemd/network/wg1.netdev"}) {
		t.Errorf("%+v", got)
	}
}
