package catalogue

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// The policy's rule names for SSH software. OpenSSH's server and client are
// judged on the key exchanges they really use, whether OpenSSH's built-in
// list or what their settings make of it, so they need no version rules: an
// old OpenSSH, or a setting that leaves out the post-quantum key exchanges,
// gets the "no-post-quantum" rule. The client's rules are the ones other SSH
// clients (PuTTY, WinSCP and so on) are given too.
const (
	SSHServerPQ   = "SSH-server-post-quantum"
	SSHServerNoPQ = "SSH-server-no-post-quantum"
	SSHClientPQ   = "SSH-client-post-quantum"
	SSHClientNoPQ = "SSH-client-no-post-quantum"
)

// OpenSSH is the name of OpenSSH's client as a program with cryptography of
// its own (ssh.exe on Windows), and OpenSSHForWindows what it was built as
// when Microsoft made it.
const (
	OpenSSH           = "OpenSSH"
	OpenSSHForWindows = "OpenSSH for Windows"
)

// Dropbear is a small SSH server, met on routers, on Alpine Linux and where a disk is
// unlocked over SSH, and DropbearClient the client that comes with it.
const (
	Dropbear       = "Dropbear"
	DropbearClient = "Dropbear client"
)

// KeyExchange is a key exchange, and the first version whose default list has
// it.
type KeyExchange struct {
	Name string
	// Capability is the algorithm that makes it post-quantum.
	Capability string
	since      []int
}

// In says whether a version of the software has it.
func (k KeyExchange) In(version string) bool { return vercmp.AtLeast(version, k.since...) }

// OpenSSHKeyExchanges are the post-quantum key exchanges in OpenSSH's default
// list.
var OpenSSHKeyExchanges = []KeyExchange{
	{"sntrup761x25519-sha512@openssh.com", SNTRUP761, []int{9, 0}},
	{"sntrup761x25519-sha512", SNTRUP761, []int{9, 9}},
	{"mlkem768x25519-sha256", MLKEM, []int{9, 9}},
}

// WindowsOpenSSHIsPQ says whether a version of Microsoft's build of OpenSSH has
// the key exchanges above, which it got later than others did.
func WindowsOpenSSHIsPQ(version string) bool { return vercmp.AtLeast(version, 10) }

// openSSHClient gives what a Windows ssh.exe can do. OpenSSH holds the names
// of key exchanges it cannot do (Windows' ssh.exe 9.5 has
// "sntrup761x25519-sha512@openssh.com" in its default list, yet offers it in
// no connection), so a name in the file is no proof: the version decides, as
// for the server.
func openSSHClient(seen Evidence) Abilities {
	result := Abilities{Capabilities: []string{}, Primitives: []string{}}
	if !vercmp.Readable(seen.Version) {
		return result
	}
	_, microsoft := Built(seen.BuiltWith, OpenSSHForWindows)
	for _, capability := range []string{MLKEM, SNTRUP761} {
		for _, kex := range OpenSSHKeyExchanges {
			if kex.Capability == capability && kex.In(seen.Version) && (!microsoft || WindowsOpenSSHIsPQ(seen.Version)) {
				result.Capabilities = append(result.Capabilities, capability)
				break
			}
		}
	}
	result.Primitives = []string{SSHClientNoPQ}
	if len(result.Capabilities) > 0 {
		result.Primitives = []string{SSHClientPQ}
	}
	return result
}

// written puts a version's numbers together: "3.5".
func written(version []int) string {
	parts := make([]string, len(version))
	for i, number := range version {
		parts[i] = strconv.Itoa(number)
	}
	return strings.Join(parts, ".")
}
