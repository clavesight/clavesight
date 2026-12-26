package diskcrypt

// The encryption that ZFS has built in, on Linux and FreeBSD. It is a setting of each
// dataset (a file system or a volume), and the zfs command says what it is: the format on the
// disk is spread over the pool, and what the kernel is asked with differs between versions.
//
// A dataset has a key of its own, or that of a dataset above it, its "encryption root". Those
// with one key are listed as one volume, or as one for each cipher if they differ in that.
// Tried 2026-12-26 with OpenZFS 2.4.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
)

// zfsProperties is what is asked. They are all the same for any user.
const zfsProperties = "encryption,encryptionroot,keyformat,keystatus,mountpoint"

// parseZFS reads lines of "name TAB property TAB value", those of one dataset together.
func parseZFS(output string) []Volume {
	type dataset map[string]string
	names, datasets := []string{}, map[string]dataset{}
	for line := range strings.Lines(output) {
		fields := strings.SplitN(strings.TrimRight(line, "\n"), "\t", 3)
		if len(fields) != 3 {
			continue
		}
		if datasets[fields[0]] == nil {
			names = append(names, fields[0])
			datasets[fields[0]] = dataset{}
		}
		datasets[fields[0]][fields[1]] = fields[2]
	}
	volumes, at := []Volume{}, map[[2]string]int{} // by root and cipher
	for _, name := range names {
		d := datasets[name]
		cipher, root := d["encryption"], d["encryptionroot"]
		if cipher == "" || cipher == "off" || cipher == "-" {
			continue
		}
		if i, known := at[[2]string{root, cipher}]; known {
			volumes[i].SameKey = append(volumes[i].SameKey, name)
			continue
		}
		at[[2]string{root, cipher}] = len(volumes)
		volume := Volume{Device: name, Format: diskreport.ZFS, Cipher: cipher}
		if d["keystatus"] == "available" {
			volume.MappedAs = name
			if strings.HasPrefix(d["mountpoint"], "/") {
				volume.MappedAs = d["mountpoint"]
			}
		}
		method := Method{Type: MethodPassphrase}
		switch d["keyformat"] {
		case "passphrase":
			method.Detail = "passphrase, PBKDF2"
		case "raw", "hex":
			method.Detail = "key file"
		}
		volume.Unlock = []Method{method}
		volumes = append(volumes, volume)
	}
	return volumes
}
