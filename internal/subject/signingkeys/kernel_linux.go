package signingkeys

import (
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// ReadKernelKeys reads the running kernel's module-signing settings and
// its trusted keys. root is "/" (the keyrings are only read there: they
// belong to the running kernel, not to files).
func ReadKernelKeys(root string) *KernelKeys {
	k := &KernelKeys{}
	release, _ := regularfile.Read(filepath.Join(root, "proc/sys/kernel/osrelease"))
	k.Release = strings.TrimSpace(string(release))
	if k.Release == "" {
		return nil
	}

	// The build settings: beside the kernel in /boot, or where some
	// distributions keep them, or from the kernel itself.
	for _, path := range []string{"boot/config-" + k.Release, "usr/lib/modules/" + k.Release + "/config", "lib/modules/" + k.Release + "/config"} {
		if data, err := regularfile.Read(filepath.Join(root, path)); err == nil {
			parseKernelConfig(string(data), k)
			break
		}
	}
	if !k.Settings {
		if file, err := regularfile.Open(filepath.Join(root, "proc/config.gz")); err == nil {
			if reader, err := gzip.NewReader(file); err == nil {
				data, _ := io.ReadAll(io.LimitReader(reader, 4<<20))
				parseKernelConfig(string(data), k)
			}
			file.Close()
		}
	}
	if data, err := regularfile.Read(filepath.Join(root, "sys/module/module/parameters/sig_enforce")); err == nil {
		k.SigEnforce = strings.TrimSpace(string(data)) == "Y"
	}
	if data, err := regularfile.Read(filepath.Join(root, "sys/kernel/security/lockdown")); err == nil {
		k.Lockdown = lockdownMode(string(data))
	}

	if root != "/" {
		return k
	}
	procKeys, err := os.ReadFile("/proc/keys")
	if err != nil {
		k.NotRead = "the kernel's keys could not be read: " + err.Error()
		return k
	}
	keys, refused, found := kernelKeysFrom(string(procKeys), keyringMembers)
	if !found {
		k.NotRead = "the kernel's keys can only be listed as root"
		return k
	}
	k.Keys, k.Refused = keys, refused
	return k
}

// keyringMembers lists a keyring's members with keyctl(KEYCTL_READ),
// which gives their serial numbers, four bytes each.
func keyringMembers(serial uint32) []uint32 {
	buffer := make([]byte, 256*1024)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, int(serial), buffer, 0)
	if err != nil || n > len(buffer) {
		return nil
	}
	members := []uint32{}
	for i := 0; i+4 <= n; i += 4 {
		members = append(members, binary.NativeEndian.Uint32(buffer[i:i+4]))
	}
	return members
}
