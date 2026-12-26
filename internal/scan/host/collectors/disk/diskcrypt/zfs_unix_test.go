//go:build linux || freebsd

package diskcrypt

import (
	"errors"
	"io/fs"
	"testing"
)

func TestZFSError(t *testing.T) {
	t.Parallel()
	failed := errors.New("exit status 1")
	if err := zfsError(failed, "bad property list: invalid property 'encryption'\nusage:\n"); err != nil {
		t.Errorf("an old ZFS: %v", err)
	}
	if err := zfsError(failed, "Permission denied the ZFS utilities must be run as root.\n"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("not root: %v", err)
	}
	if err := zfsError(failed, "internal error\nmore"); err == nil || err.Error() != "internal error" {
		t.Errorf("another: %v", err)
	}
	if err := zfsError(failed, ""); err != failed {
		t.Errorf("nothing said: %v", err)
	}
}
