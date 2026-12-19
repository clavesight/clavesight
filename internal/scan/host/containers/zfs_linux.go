//go:build linux

package containers

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// zfsPrograms are where the zfs command is installed. Not /usr/local,
// which an ordinary account can write to on some systems, as the program is
// run as root.
var zfsPrograms = []string{"/usr/sbin/zfs", "/sbin/zfs"}

// mountRun is where the folders to mount in are made: it is held in memory.
const mountRun = "/run"

// MountStopped mounts, read-only, every Incus container on ZFS that is not
// mounted. release unmounts them all and must be called; it is also called
// if the scan is interrupted. failed lists those that could not be mounted.
// Only root can do this; on a machine without Incus or ZFS nothing happens.
func MountStopped() (mounted []Mounted, failed []string, release func()) {
	release = func() {}
	if os.Geteuid() != 0 {
		return nil, nil, release
	}
	removeStale(mountRun, processRuns, unmount)
	if _, err := os.Stat("/var/lib/incus"); err != nil {
		return nil, nil, release
	}
	datasets, err := listDatasets()
	if err != nil {
		return nil, []string{"the ZFS datasets could not be listed: " + err.Error()}, release
	}

	// Unmount if the user stops the scan, also while still mounting.
	set := &mountSet{unmount: unmount}
	stop, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case <-stop:
			set.release()
			os.Exit(1)
		case <-done:
		}
	}()
	release = sync.OnceFunc(func() {
		set.release()
		signal.Stop(stop)
		close(done)
	})

	for _, d := range datasets {
		if d.Mounted {
			continue // the disk search sees it where it is
		}
		if err := set.add(mountRun, d, func(folder string) error { return mountDataset(d, folder) }); err != nil {
			failed = append(failed, d.Container+" ("+err.Error()+")")
		}
	}
	return set.list(), failed, release
}

// listDatasets asks zfs for the datasets; none if it is not installed.
func listDatasets() ([]Dataset, error) {
	for _, program := range zfsPrograms {
		if _, err := os.Stat(program); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		output, err := exec.CommandContext(ctx, program, "list", "-H", "-t", "filesystem", "-o", "name,mountpoint,mounted").Output()
		if err != nil {
			return nil, err
		}
		return parseDatasets(string(output)), nil
	}
	return nil, nil
}

// mountDataset mounts one dataset read-only, with nothing in it able to be
// run or used as a device.
func mountDataset(d Dataset, folder string) error {
	options := ""
	if !d.Legacy {
		options = "zfsutil"
	}
	flags := uintptr(syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOATIME)
	return syscall.Mount(d.Name, folder, "zfs", flags, options)
}

// unmount unmounts a folder, or detaches it to be unmounted when no longer
// in use.
func unmount(folder string) {
	if err := syscall.Unmount(folder, 0); err != nil {
		syscall.Unmount(folder, syscall.MNT_DETACH)
	}
}

// processRuns says whether a process of this number is running.
func processRuns(process int) bool {
	return !errors.Is(syscall.Kill(process, 0), syscall.ESRCH)
}
