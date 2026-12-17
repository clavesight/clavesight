//go:build linux

package running

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadedFilesCopies(t *testing.T) {
	maps := `7f1c2a000000-7f1c2a100000 r-xp 00000000 08:01 1234   /usr/lib/libssl.so.3
7f1c2b000000-7f1c2b001000 r--p 00000000 08:01 1235   /usr/lib/libdata.so
7f1c2c000000-7f1c2c086000 r-xp 00000000 08:01 1236   /usr/lib/libcrypto.so.3 (deleted)
7f1c2c100000-7f1c2c300000 r-xp 00086000 08:01 1236   /usr/lib/libcrypto.so.3 (deleted)
7f1c2d000000-7f1c2d100000 r-xp 00000000 08:01 1237   /opt/my dir/libgnutls.so.30 (deleted)
`
	files, replaced, copies := loadedFiles(bufio.NewScanner(strings.NewReader(maps)), "/proc/42")
	if len(files) != 1 || files[0] != "/usr/lib/libssl.so.3" {
		t.Errorf("files: %v", files)
	}
	if len(replaced) != 2 || replaced[0] != "/usr/lib/libcrypto.so.3" || replaced[1] != "/opt/my dir/libgnutls.so.30" {
		t.Errorf("replaced: %v", replaced)
	}
	// The first mapping that can be run stands for the file.
	if copies["/usr/lib/libcrypto.so.3"] != "/proc/42/map_files/7f1c2c000000-7f1c2c086000" ||
		copies["/opt/my dir/libgnutls.so.30"] != "/proc/42/map_files/7f1c2d000000-7f1c2d100000" {
		t.Errorf("copies: %v", copies)
	}
}

// Without root the open files of other users' processes cannot be read, so
// their ports belong to no process: they must be listed all the same.
func TestUnclaimedPorts(t *testing.T) {
	listening := map[string]socket{
		"1": {443, net.ParseIP("0.0.0.0")},
		"2": {443, net.ParseIP("::")},
		"3": {25, net.ParseIP("192.0.2.1")},
		"4": {8080, net.ParseIP("0.0.0.0")},
	}
	got := unclaimed(listening, nil, []Process{{Ports: []int{8080}}})
	if len(got) != 1 || !slices.Equal(got[0].Ports, []int{25, 443}) || got[0].Addresses[25] != "192.0.2.1" {
		t.Errorf("got %+v", got)
	}
	if got := unclaimed(listening, nil, []Process{{Ports: []int{25, 443, 8080}}}); got != nil {
		t.Errorf("all claimed: got %+v", got)
	}
}

// A UDP server is a socket bound to a port and connected to nothing. Not
// counted: a connected socket, one on loopback, and one in the ephemeral
// range, which a client takes to send from.
func TestReceivingSockets(t *testing.T) {
	table := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:01F4 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1001 2 0000000000000000 0
  11: 00000000:1194 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1002 2 0000000000000000 0
  12: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1003 2 0000000000000000 0
  13: 0A00A8C0:0123 0100A8C0:0035 01 00000000:00000000 00:00000000 00000000     0        0 1004 2 0000000000000000 0
  14: 00000000:A0B0 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1005 2 0000000000000000 0
`
	file := filepath.Join(t.TempDir(), "udp")
	if err := os.WriteFile(file, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	got := receivingBetween(32768, 60999, []string{file})
	ports := []int{}
	for _, found := range got {
		ports = append(ports, found.port)
	}
	slices.Sort(ports)
	if !slices.Equal(ports, []int{500, 4500}) { // 01F4 and 1194; not 53 (loopback), 291 (connected) or 41136 (ephemeral)
		t.Errorf("ports %v", ports)
	}
}

// A process's UDP ports are those of its sockets that are receiving.
func TestPortsOfUDP(t *testing.T) {
	folder := t.TempDir()
	for name, target := range map[string]string{"3": "socket:[1001]", "4": "socket:[2002]", "5": "socket:[1001]", "6": "/dev/null"} {
		if err := os.Symlink(target, filepath.Join(folder, name)); err != nil {
			t.Fatal(err)
		}
	}
	listening := map[string]socket{"2002": {443, net.ParseIP("0.0.0.0")}}
	receiving := map[string]socket{"1001": {500, net.ParseIP("0.0.0.0")}}
	tcp, _, udp := portsOf(folder, listening, receiving)
	if !slices.Equal(tcp, []int{443}) || !slices.Equal(udp, []int{500}) {
		t.Errorf("TCP %v, UDP %v", tcp, udp)
	}
}

// Without root, UDP ports no process claims are listed too.
func TestUnclaimedUDPPorts(t *testing.T) {
	receiving := map[string]socket{"1": {500, nil}, "2": {4500, nil}, "3": {51820, nil}}
	got := unclaimed(nil, receiving, []Process{{UDPPorts: []int{51820}}})
	if len(got) != 1 || !slices.Equal(got[0].UDPPorts, []int{500, 4500}) || got[0].Ports != nil {
		t.Errorf("got %+v", got)
	}
}
