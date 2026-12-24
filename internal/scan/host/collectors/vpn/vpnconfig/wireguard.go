// Package vpnconfig reads the settings of the VPN software on a machine:
// strongSwan (swanctl.conf, and its older ipsec.conf), Libreswan
// (ipsec.conf) and WireGuard (wg-quick, systemd-networkd and NetworkManager
// files). It only reads files: no program is run, nothing is changed, and
// private keys are never read, only whether a setting is there.
//
// The question it helps answer is the "harvest now, decrypt later" one:
// can traffic recorded today be decrypted once quantum computers exist?
// For IPsec that depends on whether the connection's key exchange always
// includes ML-KEM; for WireGuard, whether each peer has a pre-shared key
// mixed in.
package vpnconfig

// This file reads WireGuard tunnels' settings. WireGuard always agrees its
// keys with X25519, which a quantum computer could break, and has no
// post-quantum key exchange. What protects recorded traffic is the optional
// pre-shared key per peer, which is mixed into the keys: someone who later
// breaks X25519 still lacks it. So each tunnel's question is whether every
// peer has one. (This holds only if the pre-shared key itself was not sent
// over a classical channel; the files cannot tell.)
//
// Three places are read:
//
//   - wg-quick's files (/etc/wireguard/NAME.conf, on FreeBSD
//     /usr/local/etc/wireguard): [Interface] and [Peer] sections, a peer's
//     "PresharedKey = ...";
//   - systemd-networkd's .netdev files with "Kind=wireguard":
//     [WireGuardPeer] sections with PresharedKey= or PresharedKeyFile=;
//   - NetworkManager's connections with "type=wireguard":
//     [wireguard-peer.KEY] sections with "preshared-key=", or a
//     "preshared-key-flags" saying the key is kept elsewhere (by an agent,
//     or asked for each time), in which case it is not known.
//
// The keys themselves are never kept: only whether one is set. A key
// added after start-up ("wg set ... preshared-key", a PostUp command) is
// not seen.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// WireGuardTunnel is one WireGuard tunnel's settings.
type WireGuardTunnel struct {
	Name   string
	File   string
	Source string // "wg-quick", "systemd-networkd" or "NetworkManager"
	Peers  int
	// WithPresharedKey counts the peers with a pre-shared key, and
	// PresharedKeyUnknown those whose key is kept elsewhere.
	WithPresharedKey    int
	PresharedKeyUnknown int
}

// WireGuardResult is what was found.
type WireGuardResult struct {
	Tunnels []WireGuardTunnel
	// NotRead names files or folders that exist but could not be read
	// (wg-quick's folder is usually readable by root only).
	NotRead []string
	// NetworkManagerNotRead counts NetworkManager connections that could
	// not be read. NetworkManager keeps every connection readable by root
	// only, network cards included, so these say nothing about whether
	// there is a WireGuard tunnel: they are kept apart from NotRead.
	NetworkManagerNotRead int
}

// ReadWireGuard reads every WireGuard setting found in the usual places
// (under root, for scanning a mounted disk).
func ReadWireGuard(root string) WireGuardResult {
	result := WireGuardResult{}
	for _, folder := range []string{"/etc/wireguard", "/usr/local/etc/wireguard"} {
		for _, path := range filesIn(root, folder, ".conf", &result.NotRead) {
			if tunnel, ok := readINI(root, path, true, &result.NotRead); ok {
				result.add(wgQuickTunnel(path, tunnel))
			}
		}
	}
	// systemd-networkd: a file in /etc replaces one of the same name in
	// /run or /usr/lib.
	seen := map[string]bool{}
	for _, folder := range []string{"/etc/systemd/network", "/run/systemd/network", "/usr/local/lib/systemd/network", "/usr/lib/systemd/network"} {
		for _, path := range filesIn(root, folder, ".netdev", &result.NotRead) {
			if seen[filepath.Base(path)] {
				continue
			}
			seen[filepath.Base(path)] = true
			if sections, ok := readINI(root, path, false, &result.NotRead); ok {
				if tunnel, isWireGuard := networkdTunnel(path, sections); isWireGuard {
					result.add(tunnel)
				}
			}
		}
	}
	// NetworkManager likewise. Ubuntu's netplan writes its files in /run.
	seen = map[string]bool{}
	for _, folder := range []string{"/etc/NetworkManager/system-connections", "/run/NetworkManager/system-connections", "/usr/lib/NetworkManager/system-connections"} {
		for _, path := range filesIn(root, folder, ".nmconnection", &result.NotRead) {
			if seen[filepath.Base(path)] {
				continue
			}
			seen[filepath.Base(path)] = true
			unreadable := []string{}
			sections, ok := readINI(root, path, false, &unreadable)
			result.NetworkManagerNotRead += len(unreadable)
			if ok {
				if tunnel, isWireGuard := networkManagerTunnel(path, sections); isWireGuard {
					result.add(tunnel)
				}
			}
		}
	}
	return result
}

func (r *WireGuardResult) add(tunnel WireGuardTunnel) {
	r.Tunnels = append(r.Tunnels, tunnel)
}

// iniSection is one [section] of an INI-style file; keys are lower case.
type iniSection struct {
	name     string
	settings map[string]string
}

// readINI reads an INI-style file. Repeated section names stay separate
// (each [Peer] is one peer). hashEnds says that a "#" anywhere ends the line, as
// in wg-quick's files ("[Peer] # laptop"); in the others a comment has a line of
// its own, and "#" may be part of a value.
func readINI(root, path string, hashEnds bool, notRead *[]string) ([]iniSection, bool) {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			*notRead = append(*notRead, path)
		}
		return nil, false
	}
	sections := []iniSection{}
	for _, line := range strings.Split(string(data), "\n") {
		if hashEnds {
			line, _, _ = strings.Cut(line, "#")
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			sections = append(sections, iniSection{name: strings.TrimSpace(line[1 : len(line)-1]), settings: map[string]string{}})
		case len(sections) > 0 && strings.Contains(line, "="):
			key, value, _ := strings.Cut(line, "=")
			sections[len(sections)-1].settings[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	return sections, true
}

// noKey is a key of 32 zero bytes, which WireGuard takes to mean "none".
const noKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// isPresharedKey says whether a setting's value is a pre-shared key.
func isPresharedKey(value string) bool { return value != "" && value != noKey }

// wgQuickTunnel reads a wg-quick file: the tunnel is named after the file.
func wgQuickTunnel(path string, sections []iniSection) WireGuardTunnel {
	tunnel := WireGuardTunnel{Name: strings.TrimSuffix(filepath.Base(path), ".conf"), File: path, Source: "wg-quick"}
	for _, s := range sections {
		if strings.EqualFold(s.name, "Peer") {
			tunnel.Peers++
			if isPresharedKey(s.settings["presharedkey"]) {
				tunnel.WithPresharedKey++
			}
		}
	}
	return tunnel
}

// networkdTunnel reads a systemd-networkd .netdev file, if it is WireGuard.
func networkdTunnel(path string, sections []iniSection) (WireGuardTunnel, bool) {
	tunnel := WireGuardTunnel{Name: strings.TrimSuffix(filepath.Base(path), ".netdev"), File: path, Source: "systemd-networkd"}
	isWireGuard := false
	for _, s := range sections {
		switch {
		case strings.EqualFold(s.name, "NetDev"):
			isWireGuard = strings.EqualFold(s.settings["kind"], "wireguard")
			if name := s.settings["name"]; name != "" {
				tunnel.Name = name
			}
		case strings.EqualFold(s.name, "WireGuardPeer"):
			tunnel.Peers++
			if isPresharedKey(s.settings["presharedkey"]) || s.settings["presharedkeyfile"] != "" {
				tunnel.WithPresharedKey++
			}
		}
	}
	return tunnel, isWireGuard
}

// networkManagerTunnel reads a NetworkManager connection, if it is
// WireGuard. "preshared-key-flags" is a bit set: 1 means an agent keeps the
// secret and 2 that it is asked for each time, so it is not in the file but
// may well exist; 4 means none is needed.
func networkManagerTunnel(path string, sections []iniSection) (WireGuardTunnel, bool) {
	tunnel := WireGuardTunnel{Name: strings.TrimSuffix(filepath.Base(path), ".nmconnection"), File: path, Source: "NetworkManager"}
	isWireGuard := false
	for _, s := range sections {
		switch {
		case s.name == "connection":
			isWireGuard = s.settings["type"] == "wireguard"
			if id := s.settings["id"]; id != "" {
				tunnel.Name = id
			}
		case strings.HasPrefix(s.name, "wireguard-peer."):
			tunnel.Peers++
			flags, _ := strconv.Atoi(s.settings["preshared-key-flags"])
			switch {
			case isPresharedKey(s.settings["preshared-key"]):
				tunnel.WithPresharedKey++
			case flags&(1|2) != 0:
				tunnel.PresharedKeyUnknown++
			}
		}
	}
	return tunnel, isWireGuard
}

// filesIn lists a folder's files ending in suffix, in name order. A folder
// that exists but cannot be listed is noted.
func filesIn(root, folder, suffix string, notRead *[]string) []string {
	entries, err := os.ReadDir(filepath.Join(root, folder))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			*notRead = append(*notRead, folder)
		}
		return nil
	}
	paths := []string{}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), suffix) {
			paths = append(paths, filepath.ToSlash(filepath.Join(folder, entry.Name())))
		}
	}
	sort.Strings(paths)
	return paths
}
