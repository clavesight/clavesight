//go:build linux || freebsd

package diskcrypt

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// zfsPrograms are where the system has the zfs command. Not /usr/local, which an ordinary
// account can write to on some systems, as the program may be run as root.
var zfsPrograms = []string{"/usr/sbin/zfs", "/sbin/zfs"}

// ReadZFS asks the zfs command for the encrypted datasets of the pools in use. A machine
// without ZFS has none.
func ReadZFS() ([]Volume, error) {
	// The command loads ZFS into the kernel if it is not there, and a scan changes nothing.
	loaded := "/sys/module/zfs"
	if runtime.GOOS == "freebsd" {
		loaded = "/dev/zfs"
	}
	if _, err := os.Stat(loaded); err != nil {
		return nil, nil
	}
	for _, program := range zfsPrograms {
		if _, err := os.Stat(program); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		command := exec.CommandContext(ctx, program, "get", "-H", "-p", "-t", "filesystem,volume", "-o", "name,property,value", zfsProperties)
		command.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		problem := &bytes.Buffer{}
		command.Stderr = problem
		output, err := command.Output()
		if err != nil {
			return nil, zfsError(err, problem.String())
		}
		return parseZFS(string(output)), nil
	}
	return nil, nil
}

// zfsError makes an error of what the command said. It is nil for a ZFS from before 0.8,
// which had no encryption.
func zfsError(err error, said string) error {
	first, _, _ := strings.Cut(strings.TrimSpace(said), "\n")
	switch {
	case strings.Contains(first, "invalid property"):
		return nil
	case strings.Contains(first, "ermission denied"):
		return fs.ErrPermission
	case first != "":
		return errors.New(first)
	}
	return err
}
