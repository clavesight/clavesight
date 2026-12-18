package containers

// This file keeps track of the folders the containers are mounted in, so
// that they are unmounted once, whether the scan ends or is interrupted,
// and clears up after a scan that was killed. zfs_linux.go mounts.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// MountFolder starts the names of the folders containers are mounted in,
// followed by the number of the process that made it.
const MountFolder = "clavesight-mount-"

// Mounted is a container mounted for the scan.
type Mounted struct {
	Dataset
	Folder string // where it is mounted now
}

// mountSet is one folder of mounted containers.
type mountSet struct {
	unmount func(folder string)

	mu      sync.Mutex // an interrupt may release while mounting goes on
	top     string     // the folder holding them; "" until one is needed
	mounted []Mounted
	closed  bool
}

// add mounts one dataset, with mount, in a new folder under run.
func (s *mountSet) add(run string, d Dataset, mount func(folder string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.top == "" {
		// A folder only root can enter.
		top, err := os.MkdirTemp(run, MountFolder+strconv.Itoa(os.Getpid())+"-")
		if err != nil {
			return err
		}
		s.top = top
	}
	folder, err := os.MkdirTemp(s.top, "")
	if err != nil {
		return err
	}
	if err := mount(folder); err != nil {
		os.Remove(folder)
		return err
	}
	s.mounted = append(s.mounted, Mounted{Dataset: d, Folder: folder})
	return nil
}

// list gives what is mounted.
func (s *mountSet) list() []Mounted {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mounted(nil), s.mounted...)
}

// release unmounts everything and removes the folders. Nothing is mounted
// after it. It may be called again.
func (s *mountSet) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, m := range s.mounted {
		s.unmount(m.Folder)
		os.Remove(m.Folder) // only ever an empty folder
	}
	if s.top != "" {
		os.Remove(s.top)
	}
	s.mounted, s.top = nil, ""
}

// removeStale unmounts and removes the folders under run that scans no
// longer running left behind (one killed outright cannot unmount). A folder
// with anything left in it stays: only empty folders are removed.
func removeStale(run string, running func(process int) bool, unmount func(folder string)) {
	tops, _ := filepath.Glob(filepath.Join(run, MountFolder+"*"))
	for _, top := range tops {
		number, _, found := strings.Cut(strings.TrimPrefix(filepath.Base(top), MountFolder), "-")
		process, err := strconv.Atoi(number)
		if !found || err != nil || process <= 0 || running(process) {
			continue
		}
		entries, err := os.ReadDir(top)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			folder := filepath.Join(top, entry.Name())
			unmount(folder)
			os.Remove(folder)
		}
		os.Remove(top)
	}
}
