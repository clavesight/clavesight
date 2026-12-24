package vpn

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject/vpn"
)

// writeFile makes a file under root, with its folders.
func writeFile(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestVPNAnswers checks the answer for each kind of connection and tunnel,
// from the files to the answer that the subject works out from the report.
func TestVPNAnswers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the VPN settings read here are those of Linux and FreeBSD")
	}
	root := t.TempDir()
	// Red Hat's layout: strongSwan under /etc/strongswan, Libreswan in
	// /etc/ipsec.conf (its program pluto is there).
	writeFile(t, root, "/etc/strongswan/swanctl/swanctl.conf", `connections {
    required { proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768 }
    optional { proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none }
    noneFirst { proposals = aes256gcm16-prfsha384-ecp256-ke1_none-ke1_mlkem768 }
    second { proposals = aes256gcm16-prfsha384-ecp256, aes256gcm16-prfsha384-ecp256-ke1_mlkem768 }
    unset { remote_addrs = 192.0.2.1 }
    both {
        version = 0
        proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768
    }
}
`)
	writeFile(t, root, "/etc/strongswan/ipsec.conf", `conn loose
	keyexchange=ikev2
	ike=aes256-sha256-ecp256-ke1_mlkem768
`)
	writeFile(t, root, "/usr/libexec/ipsec/pluto", "")
	writeFile(t, root, "/etc/ipsec.conf", `config setup
include /etc/crypto-policies/back-ends/libreswan.config
conn pq
	ike=aes_gcm256-sha2_256-dh19;addke1=ml_kem_768
conn policy
	right=192.0.2.2
conn old
	keyexchange=ikev1
	ike=aes-sha2;dh19
`)
	writeFile(t, root, "/etc/crypto-policies/back-ends/libreswan.config", "conn %default\n\tike=aes_gcm256-sha2_512-dh19+dh14\n")
	writeFile(t, root, "/etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = a\n[Peer]\nPresharedKey = b\n[Peer]\nPresharedKey = c\n")
	writeFile(t, root, "/etc/wireguard/wg1.conf", "[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = d\n")

	want := map[string]string{
		"strongSwan connection required":  hostreport.ReadyYes,
		"strongSwan connection optional":  hostreport.ReadyYes, // a peer that prefers ML-KEM gets it
		"strongSwan connection noneFirst": hostreport.ReadyNo,  // and here it does not
		"strongSwan connection second":    hostreport.ReadyNo,
		"strongSwan connection unset":     hostreport.ReadyNo,
		"strongSwan connection both":      hostreport.ReadyYes, // IKEv1 accepted too
		"strongSwan connection loose":     hostreport.ReadyYes, // ike= without "!", so the default proposals come after
		"Libreswan connection pq":         hostreport.ReadyYes,
		"Libreswan connection policy":     hostreport.ReadyNo, // the crypto policy's list
		"Libreswan connection old":        hostreport.ReadyNo, // IKEv1
		"WireGuard tunnel wg0 (wg-quick)": hostreport.ReadyYes,
		"WireGuard tunnel wg1 (wg-quick)": hostreport.ReadyNo,
	}
	report := &hostreport.Report{FIPSMode: scalar.No}
	collectVPN(report, root)
	vpn.Subject{}.AnswerEntries(report)
	if report.VPN == nil {
		t.Fatal("no VPN settings found")
	}
	parts := vpn.Subject{}.Stacks(report)
	if len(parts) != len(want) {
		t.Errorf("%d parts, want %d: %+v", len(parts), len(want), parts)
	}
	for _, part := range parts {
		if answer, known := want[part.What]; !known || answer != part.PostQuantum {
			t.Errorf("%s: %s (%s), want %q", part.What, part.PostQuantum, part.Why, answer)
		}
	}
	for _, c := range report.VPN.IPsec {
		if c.Name == "policy" && c.ProposalsSetIn != "/etc/crypto-policies/back-ends/libreswan.config" {
			t.Errorf("policy: proposals set in %q", c.ProposalsSetIn)
		}
		if c.Name == "pq" && (len(c.KeyExchange) != 2 || c.KeyExchange[1].Name != "ML-KEM-768" || c.KeyExchange[0].Primitives[0] != "P-256") {
			t.Errorf("pq: key exchanges %+v", c.KeyExchange)
		}
	}

	// In FIPS mode, Libreswan refuses ML-KEM; strongSwan does not.
	report = &hostreport.Report{FIPSMode: scalar.Yes}
	collectVPN(report, root)
	vpn.Subject{}.AnswerEntries(report)
	for _, part := range (vpn.Subject{}).Stacks(report) {
		switch part.What {
		case "Libreswan connection pq":
			if part.PostQuantum != hostreport.ReadyNo {
				t.Errorf("FIPS: Libreswan pq is %s", part.PostQuantum)
			}
		case "strongSwan connection required":
			if part.PostQuantum != hostreport.ReadyYes {
				t.Errorf("FIPS: strongSwan required is %s", part.PostQuantum)
			}
		}
	}

	// The installed Libreswan's version: ML-KEM only from 5.4, and an
	// additional round enforced only from 5.4.2.
	for version, answer := range map[string]string{"5.4.2-1.el10_3": hostreport.ReadyYes, "5.4.1-1.fc43": hostreport.ReadyNo, "4.12_4": hostreport.ReadyNo, "1:5.5.0-1": hostreport.ReadyYes} {
		report = &hostreport.Report{FIPSMode: scalar.No, Packages: []softwarereport.Package{{Manager: "rpm", Name: "libreswan", Version: version}}}
		collectVPN(report, root)
		vpn.Subject{}.AnswerEntries(report)
		for _, part := range (vpn.Subject{}).Stacks(report) {
			if part.What == "Libreswan connection pq" && part.PostQuantum != answer {
				t.Errorf("Libreswan %s: %s (%s), want %s", version, part.PostQuantum, part.Why, answer)
			}
		}
	}

	// Nothing found: nothing recorded.
	report = &hostreport.Report{}
	collectVPN(report, t.TempDir())
	if report.VPN != nil {
		t.Errorf("VPN settings found on an empty disk: %+v", report.VPN)
	}
}
