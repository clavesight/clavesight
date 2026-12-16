//go:build linux

package containers

// Finding the containers that are running now, whatever runs them. A
// container is a group of processes with a file system of their own: a
// mount namespace unlike ours, whose root is not the same folder as ours (a
// service with a private /tmp has its own mount namespace too, but the same
// root, and is not a container). Its oldest process stands for it, and that
// process's /proc/<pid>/root is the container's whole file system, as the
// container sees it, bind mounts and secrets included.
//
// This does not depend on the PID namespace, so the containers of a pod that
// shares one (Kubernetes' shareProcessNamespace) are found, each with its
// own file system. A sandbox that gives a program its own root (a snap, a
// service with RootDirectory) is found too, as "container (process N)".

import (
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Running is one running container.
type Running struct {
	Name string // for example "Docker container web"
	Pid  int    // its oldest process, as this machine numbers it
	Root string // /proc/<pid>/root
}

// FindRunning lists the running containers. It needs to be run as root to
// see other users' processes; the others are not seen.
func FindRunning() []Running {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	pids := []int{}
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && pid != os.Getpid() {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids) // the oldest first, as far as numbers tell

	ownMount, _ := os.Readlink("/proc/self/ns/mnt")
	ownRoot, rootErr := os.Stat("/")
	seen := map[string]bool{ownMount: true}
	found := []Running{}
	for _, pid := range pids {
		folder := "/proc/" + strconv.Itoa(pid)
		mount, err := os.Readlink(folder + "/ns/mnt")
		if err != nil || seen[mount] {
			continue
		}
		seen[mount] = true // one look at each mount namespace
		root, err := os.Stat(folder + "/root")
		if err != nil || rootErr != nil || os.SameFile(ownRoot, root) {
			continue // the same root as ours: not a container
		}
		found = append(found, Running{Name: runningName(folder, pid), Pid: pid, Root: folder + "/root"})
	}
	return found
}

// How each runtime puts the container into the process's control group.
var (
	dockerGroup = regexp.MustCompile(`docker[-/]([0-9a-f]{64})`)
	podmanGroup = regexp.MustCompile(`libpod-([0-9a-f]{64})`)
	incusGroup  = regexp.MustCompile(`(?:lxc|incus)\.payload\.([^/.]+)`)
	otherGroup  = regexp.MustCompile(`(?:crio|cri-containerd)-([0-9a-f]{64})`)
)

// runningName says what a container is, from its control group.
func runningName(folder string, pid int) string {
	data, _ := os.ReadFile(folder + "/cgroup")
	group := string(data)
	if match := dockerGroup.FindStringSubmatch(group); match != nil {
		if name := dockerContainerName(match[1]); name != "" {
			return "Docker container " + name
		}
		return "Docker container " + short(match[1])
	}
	if match := podmanGroup.FindStringSubmatch(group); match != nil {
		return "Podman container " + short(match[1])
	}
	if match := incusGroup.FindStringSubmatch(group); match != nil {
		return "Incus container " + match[1]
	}
	if match := otherGroup.FindStringSubmatch(group); match != nil {
		if pod := kubernetesPod(folder + "/root"); pod != "" && strings.Contains(group, "kubepods") {
			return "Kubernetes pod " + pod + " (container " + short(match[1]) + ")"
		}
		return "container " + short(match[1])
	}
	return "container (process " + strconv.Itoa(pid) + ")"
}

// searchDomain finds the namespace in a pod's resolv.conf: Kubernetes puts
// "<namespace>.svc.cluster.local" first among the search domains.
var searchDomain = regexp.MustCompile(`(?m)^search\s+([a-z0-9-]+)\.svc\.`)

// kubernetesPod names a Kubernetes pod from inside a container of it, with no
// call to the cluster: the pod's host name is the pod's name, and its
// namespace is in its DNS search list. "" if either is not there.
func kubernetesPod(root string) string {
	hostname := readFromRunning(root, "etc/hostname")
	match := searchDomain.FindSubmatch(readFromRunning(root, "etc/resolv.conf"))
	name := strings.TrimSpace(string(hostname))
	if match == nil || name == "" {
		return ""
	}
	return string(match[1]) + "/" + name
}

// maxSmallFile is far more than a host name or a resolv.conf needs.
const maxSmallFile = 64 << 10

// readFromRunning reads a small file of a running container, nil if it cannot.
//
// Whoever runs the container controls these files, and can change them while
// we look, so checking first and reading afterwards (as View.Locate does) is
// not enough here:
//   - os.Root refuses a link that leads out of the container, which would
//     otherwise put one of this machine's files into the report;
//   - O_NONBLOCK stops a named pipe making the scan wait for ever, and the
//     file is checked after it is opened, so it cannot be swapped;
//   - only the first maxSmallFile bytes are read.
//
// os.Root also refuses a link starting with "/", even one meant to stay
// inside. Kubernetes puts plain files here, so nothing is lost.
func readFromRunning(root, path string) []byte {
	container, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	defer container.Close()
	file, err := container.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSmallFile))
	if err != nil {
		return nil
	}
	return data
}

// dockerContainerName reads a Docker container's name, "" if it is not known.
func dockerContainerName(id string) string {
	var config struct {
		Name string `json:"Name"`
	}
	if !readJSON("/var/lib/docker/containers/"+id+"/config.v2.json", &config) {
		return ""
	}
	return strings.TrimPrefix(config.Name, "/")
}
