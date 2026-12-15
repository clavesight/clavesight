//go:build linux

package containers

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// MountFolder starts the names of the folders containers are mounted in.
const MountFolder = "clavesight-mount-"

// Mounted is a container mounted for the scan.
type Mounted struct {
	Dataset
	Folder string // where it is mounted now
}

// zfsPrograms are where the zfs command is installed.
var zfsPrograms = []string{"/usr/sbin/zfs", "/sbin/zfs", "/usr/local/sbin/zfs"}

// MountStopped mounts, read-only, every Incus container on ZFS that is not
// mounted. release unmounts them all and must be called; it is also called
// if the scan is interrupted. failed lists those that could not be mounted.
// Only root can do this; on a machine without Incus or ZFS nothing happens.
func MountStopped() (mounted []Mounted, failed []string, release func()) {
	release = func() {}
	if os.Geteuid() != 0 {
		return nil, nil, release
	}
	if _, err := os.Stat("/var/lib/incus"); err != nil {
		return nil, nil, release
	}
	datasets := []Dataset{}
	for _, program := range zfsPrograms {
		if _, err := os.Stat(program); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		output, err := exec.CommandContext(ctx, program, "list", "-H", "-t", "filesystem", "-o", "name,mountpoint,mounted").Output()
		if err != nil {
			return nil, []string{"the ZFS datasets could not be listed: " + err.Error()}, release
		}
		datasets = parseDatasets(string(output))
		break
	}

	top := ""
	release = func() {
		for _, m := range mounted {
			if err := syscall.Unmount(m.Folder, 0); err != nil {
				// Detach it, to be unmounted when no longer in use.
				syscall.Unmount(m.Folder, syscall.MNT_DETACH)
			}
			os.Remove(m.Folder) // only ever an empty folder
		}
		if top != "" {
			os.Remove(top)
		}
		mounted = nil
	}
	for _, d := range datasets {
		if d.Mounted {
			continue // the disk search sees it where it is
		}
		if top == "" {
			// A folder only root can enter, on /run (held in memory).
			var err error
			if top, err = os.MkdirTemp("/run", MountFolder); err != nil {
				return nil, []string{"no folder to mount containers in: " + err.Error()}, release
			}
		}
		folder := filepath.Join(top, fmt.Sprint(len(mounted)+len(failed)))
		if err := os.Mkdir(folder, 0o700); err != nil {
			failed = append(failed, d.Container+" ("+err.Error()+")")
			continue
		}
		// Read-only, and nothing in it can be run or used as a device.
		options := ""
		if !d.Legacy {
			options = "zfsutil"
		}
		flags := uintptr(syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOATIME)
		if err := syscall.Mount(d.Name, folder, "zfs", flags, options); err != nil {
			os.Remove(folder)
			failed = append(failed, d.Container+" ("+err.Error()+")")
			continue
		}
		mounted = append(mounted, Mounted{Dataset: d, Folder: folder})
	}

	// Unmount if the user stops the scan.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	unmount := release
	release = func() {
		signal.Stop(stop)
		close(done)
		unmount()
	}
	go func() {
		select {
		case <-stop:
			unmount()
			os.Exit(1)
		case <-done:
		}
	}()
	return mounted, failed, release
}
