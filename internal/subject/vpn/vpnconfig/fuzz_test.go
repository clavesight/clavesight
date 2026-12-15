package vpnconfig

// Fuzz tests: they feed the readers of VPN settings files (strongSwan's
// swanctl.conf, ipsec.conf for Libreswan and strongSwan, and WireGuard's
// files) with random changes of real-shaped ones, to find input that makes
// them crash (a "panic"), hang or use too much memory. Settings files are
// written by hand, so may hold anything.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./host/vpnconfig -run '^$' -fuzz '^FuzzSettingsFiles$' -fuzztime 5m

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzSettingsFiles checks each reader on a settings file holding the
// fuzzed text. The file includes itself, so includes are tested too.
func FuzzSettingsFiles(f *testing.F) {
	f.Add(`connections {
    template { proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768 }
    site-b : connections.template {
        children { net { esp_proposals = aes256gcm16-ecp256 # a comment
        } }
    }
}
include *.conf
`)
	f.Add("config setup\nconn %default\n\tike=aes256-sha2;dh19+mlkem768\nconn vpn\n\talso=%default\n\tauto=start\ninclude /etc/*.conf\n")
	f.Add("[Interface]\nPrivateKey = not read\n[Peer]\nPublicKey = x\nPresharedKey = y\n")

	root := f.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "wireguard"), 0o755); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, path := range []string{"/etc/settings.conf", "/etc/wireguard/wg0.conf"} {
			if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ReadSwanctl(root, "/etc/settings.conf")
		ReadIPsecConf(root, "/etc/settings.conf", "Libreswan")
		ReadIPsecConf(root, "/etc/settings.conf", "strongSwan")
		ReadWireGuard(root)
	})
}

// FuzzProposals checks the reading of a proposal list, in strongSwan's and
// Libreswan's forms.
func FuzzProposals(f *testing.F) {
	f.Add("aes256-sha256-x25519-ke1_mlkem768, aes128gcm16-prfsha256-ecp256")
	f.Add("aes256-sha2;dh19+mlkem768")
	f.Fuzz(func(t *testing.T, value string) {
		for _, proposal := range append(ParseStrongSwan(value), ParseLibreswan(value)...) {
			proposal.RequiresMLKEM()
			proposal.RequiresMLKEMFirst()
			proposal.OffersMLKEM()
		}
	})
}
