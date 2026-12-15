//go:build linux

package running

import (
	"bufio"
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
