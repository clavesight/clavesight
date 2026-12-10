package results

// This file works out which machine clavesight is running on, so that each
// record in the results file says where it was made.
//
// Why it matters: "localhost:443" scanned on server 1 and "localhost:443"
// scanned on server 2 are two different servers, and so are clients seen
// by listeners on two machines. To tell them apart, the results need an
// identity for the machine that does not clash. Host names can clash (two
// machines called "web01" in different domains, or in isolated networks),
// so each record also gets a machine ID:
//
//  1. The operating system's own machine ID, made when the system was
//     installed: /etc/machine-id on Linux, the MachineGuid registry value
//     on Windows, the IOPlatformUUID on macOS. It survives reboots and
//     hardware changes. (Virtual machines cloned without being
//     "generalised" share it; use -machine for those.)
//  2. If that cannot be read: the lowest hardware (MAC) address of the
//     machine's network cards, leaving out loopback, virtual and randomised
//     addresses (those marked "locally administered"). This changes if
//     that network card is replaced or removed.
//  3. If neither works: the host name.
//
// The ID is never stored as it is, but as the start of its SHA-256 hash,
// so a CBOM handed to someone else does not reveal the machine's GUID or
// hardware addresses. (systemd's documentation asks for the same with
// /etc/machine-id.)
//
// The -machine option replaces all of this with a name you choose.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"sort"
	"strings"
)

// Where a machine ID came from (Origin.IDSource).
const (
	IDFromSystem   = "system"   // the operating system's machine ID
	IDFromMAC      = "mac"      // a network card's hardware address
	IDFromHostName = "hostname" // the host name, when nothing better was found
	IDFromOption   = "option"   // given with -machine
)

// Origin says which machine made a record.
type Origin struct {
	Name     string // the host name (or the -machine name), for people to read
	ID       string // a short identity that does not clash, for telling machines apart
	IDSource string // where ID came from: system, mac, hostname or option
}

// ThisMachine works out the identity of the machine clavesight is running
// on. If chosen is not empty (the -machine option), it is used as both the
// name and the ID instead.
func ThisMachine(chosen string) Origin {
	if chosen = strings.TrimSpace(chosen); chosen != "" {
		return Origin{Name: chosen, ID: chosen, IDSource: IDFromOption}
	}

	name, _ := os.Hostname()
	origin := Origin{Name: name}
	if id := systemMachineID(); id != "" {
		origin.ID, origin.IDSource = hashID(id), IDFromSystem
	} else if mac := lowestMAC(); mac != "" {
		origin.ID, origin.IDSource = hashID(mac), IDFromMAC
	} else if name != "" {
		origin.ID, origin.IDSource = hashID(strings.ToLower(name)), IDFromHostName
	}
	return origin
}

// hashID turns a raw machine ID into the first 16 hex characters of its
// SHA-256 hash: short enough to read, long enough never to clash by chance.
func hashID(raw string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(raw))))
	return hex.EncodeToString(sum[:])[:16]
}

// lowestMAC returns the lowest real hardware address of the machine's
// network cards, or "" if there is none. The lowest is used, rather than
// all of them, so that plugging in a USB network adapter or starting a VPN
// usually does not change the answer.
func lowestMAC() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	addresses := []string{}
	for _, i := range interfaces {
		mac := i.HardwareAddr
		switch {
		case i.Flags&net.FlagLoopback != 0:
			continue // the loopback interface has no real address
		case len(mac) != 6 || bytes.Equal(mac, make([]byte, 6)):
			continue // not an Ethernet or Wi-Fi address, or all zero
		case mac[0]&0x02 != 0:
			continue // "locally administered": made up by software (Docker, VPNs, random Wi-Fi addresses)
		}
		addresses = append(addresses, mac.String())
	}
	if len(addresses) == 0 {
		return ""
	}
	sort.Strings(addresses)
	return addresses[0]
}
