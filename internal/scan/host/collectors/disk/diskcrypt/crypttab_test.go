package diskcrypt

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Volumes whose header is where /etc/crypttab says, open and closed.
func TestHeadersElsewhere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("has no crypttab, and a link needs an administrator")
	}
	root := t.TempDir()
	diskFile(t, root, "proc/partitions", []byte("8 1 9 sda1\n8 2 9 sda2\n8 3 9 sda3\n8 4 9 sda4\n8 5 9 sda5\n8 6 9 sda6\n"))
	for _, name := range []string{"sda1", "sda2", "sda3", "sda4", "sda5"} {
		diskFile(t, root, "dev/"+name, make([]byte, 8192))
	}
	diskFile(t, root, "dev/sda6", luks2Image(`{"segments":{"0":{"encryption":"own-header"}}}`))
	diskFile(t, root, "etc/luks/a.img", luks2Image(`{"segments":{"0":{"encryption":"aes-xts-plain64"}}}`))
	diskFile(t, root, "etc/luks/b.img", luks1Image(1, 8, ""))
	diskFile(t, root, "etc/luks/none.img", make([]byte, 8192))
	os.MkdirAll(filepath.Join(root, "dev/disk/by-partuuid"), 0o755)
	if err := os.Symlink("../../sda2", filepath.Join(root, "dev/disk/by-partuuid/12-34")); err != nil {
		t.Fatal(err)
	}
	diskFile(t, root, "etc/crypttab", []byte(`# name device key options
#off /dev/sda5 none header=/etc/luks/a.img
open UUID=not-there none luks,header=/etc/luks/a.img,discard
closed PARTUUID="12-34" none header=/etc/luks/b.img
short /dev/sda3
usb /dev/sda3 none header=/luks/c.img:UUID=5
gone /dev/sda3 none header=/not/there
relative /dev/sda3 none header=a.img
folder /dev/sda3 none header=/etc/luks
wrong /dev/sda4 none header=/etc/luks/none.img
outside /etc/luks/a.img none header=/etc/luks/a.img
own /dev/sda6 none header=/etc/luks/a.img
`))
	diskFile(t, root, "sys/block/dm-0/dm/uuid", []byte("CRYPT-LUKS2-0123-open\n"))
	diskFile(t, root, "sys/block/dm-0/dm/name", []byte("open\n"))
	diskFile(t, root, "sys/block/dm-0/slaves/sda1", nil)

	result, err := Read(root)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, v := range result.Volumes {
		got = append(got, words(v)+" "+v.HeaderFile)
	}
	want := []string{
		`/dev/sda1 "open" LUKS2 aes-xts-plain64/0; unread:  /etc/luks/a.img`,
		`/dev/sda2 "" LUKS1 aes-xts-plain64/512; passphrase or key file; unread:  /etc/luks/b.img`,
		`/dev/sda6 "" LUKS2 own-header/0; unread:  `,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
