package containers

// What a running container was started with, as its runtime has it on this machine: the file
// "config.json" that every runtime makes for runc or crun. It is for a program that has
// written over its own command line.
//
// The file has the container's variables too, which can be passwords: only the command and
// the folder it starts in are taken from it. A command can hold passwords as well. It gets
// the same treatment as one that /proc shows: what is not asked for is dropped at once
// (package running).

import (
	"path/filepath"
	"regexp"
)

// taskFolders are where containerd keeps the files of running containers, by namespace and
// number: the system's, the one that Docker can start itself, and k3s's.
var taskFolders = []string{"/run/containerd", "/run/docker/containerd/daemon", "/run/k3s/containerd"}

// CommandOf gives the command that a container was started with, and the folder it starts
// in, from the control group of one of its processes: none if it is in no container, or it
// is not known. root is "/" except in tests.
func CommandOf(root, group string) (command []string, folder string) {
	id := ""
	for _, runtime := range []*regexp.Regexp{dockerGroup, podmanGroup, otherGroup, kubernetesGroup} {
		if match := runtime.FindStringSubmatch(group); match != nil {
			id = match[1]
			break
		}
	}
	if id == "" {
		return nil, ""
	}
	files := []string{}
	for _, tasks := range taskFolders {
		found, _ := filepath.Glob(filepath.Join(root, tasks, "io.containerd.runtime.v2.task/*", id, "config.json"))
		files = append(files, found...)
	}
	for _, base := range storageBases(root) { // Podman and CRI-O
		files = append(files, filepath.Join(root, base, "overlay-containers", id, "userdata/config.json"))
	}
	for _, file := range files {
		var config struct {
			Process struct {
				Args []string
				Cwd  string
			}
		}
		if readJSON(file, &config) && len(config.Process.Args) > 0 {
			return config.Process.Args, config.Process.Cwd
		}
	}
	return nil, ""
}
