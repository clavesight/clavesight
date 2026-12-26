// Package vpnreport is the part of a machine's report about its VPNs: the
// IPsec connections, the WireGuard tunnels and the software.
package vpnreport

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// Settings is what the machine's VPN settings say.
type Settings struct {
	IPsec     []IPsecConnection `json:"ipsec"`
	WireGuard []WireGuardTunnel `json:"wireguard"`
	// NotRead lists settings files or folders that exist but could not be
	// read (usually because only root may), so some may be missing.
	NotRead []string `json:"not_read"`
}

// What Program.MLKEMSetting says.
const (
	On  = "on"
	Off = "off"
)

// Program is VPN software found on the machine: what it is, which
// version, and the daemon that runs it.
type Program struct {
	Name string `json:"name"` // "strongSwan", "Libreswan", "Tailscale" or "NetBird"
	// Version is the software's own version ("5.4.2"), from its package.
	// Empty if no package was found (built from source).
	Version string `json:"version,omitempty"`
	// Program is the daemon's file, which a running program is seen to use.
	// Empty if only the package was found.
	Program string `json:"program,omitempty"`
	// MLKEMSetting is On or Off if the running program was told to use ML-KEM or not to
	// (NetBird), "" if nothing says.
	MLKEMSetting string `json:"mlkem_setting,omitempty"`
}

// IPsecConnection is one strongSwan or Libreswan connection.
type IPsecConnection struct {
	Software   string `json:"software"` // "strongSwan" or "Libreswan"
	Name       string `json:"name"`
	File       string `json:"file"`
	IKEVersion string `json:"ike_version"` // "IKEv2", "IKEv1", "IKEv1 or IKEv2"

	// Proposals are the IKE proposals as written; empty if not set, so the
	// program's default ones apply. ProposalsSetIn is the file they come
	// from (Red Hat's crypto policy file, for example).
	Proposals      string `json:"proposals,omitempty"`
	ProposalsSetIn string `json:"proposals_set_in,omitempty"`
	// AddsDefault: strongSwan's ipsec.conf adds its default proposals to a
	// list that does not end with "!".
	AddsDefault  bool     `json:"adds_default_proposals"`
	ESPProposals []string `json:"esp_proposals"`

	// KeyExchange are the key exchanges the proposals name, classified, as
	// a network scan of IKE reports them (with their IANA number).
	KeyExchange []ikereport.AlgorithmReport `json:"key_exchange"`
	// PostQuantum and Why are worked out from the
	// fields above, and records leave them out (Report.Facts).
	PostQuantum string `json:"-"` // "yes", "no"
	Why         string `json:"-"`
}

// WireGuardTunnel is one WireGuard tunnel.
type WireGuardTunnel struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Source string `json:"source"` // "wg-quick", "systemd-networkd", "NetworkManager"
	Peers  int    `json:"peers"`
	// PeersWithPresharedKey counts the peers with a pre-shared key, and
	// PeersKeyElsewhere those whose key is kept outside the file.
	PeersWithPresharedKey int `json:"peers_with_preshared_key"`
	PeersKeyElsewhere     int `json:"peers_preshared_key_elsewhere"`

	KeyExchange []settingreport.Algorithm `json:"key_exchange"` // X25519, always
	// PostQuantum and Why are worked out from the peer counts, and records
	// leave them out (Report.Facts).
	PostQuantum string `json:"-"` // "yes", "no", "unknown"; "" with no peers
	Why         string `json:"-"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartVPNKex       = "vpn_ipsec_kex" // the algorithm's name
	PartWireGuardKex = "wireguard_kex" // the algorithm's name
)
