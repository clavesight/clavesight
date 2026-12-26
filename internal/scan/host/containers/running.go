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
	"errors"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Running is one running container.
type Running struct {
	Name string // for example "Docker container web"
	Pid  int    // its oldest process, as this machine numbers it
	Root string // /proc/<pid>/root

	// Layer is the folder with what the container has written itself, "" if it is not
	// known. It tells which container of Names.Images this is.
	Layer string
}

// FindRunning lists the running containers. It needs to be run as root to
// see other users' processes; the others are not seen.
func FindRunning() []Running { return findRunning("/proc", "/", os.Getpid()) }

// findRunning is FindRunning for the processes in proc, seen by the process
// self, whose own files are under own.
func findRunning(proc, own string, self int) []Running {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	pids := []int{}
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && pid != self {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids) // the oldest first, as far as numbers tell

	ownMount, _ := os.Readlink(proc + "/self/ns/mnt")
	ownRoot, rootErr := os.Stat(own)
	seen := map[string]bool{ownMount: true}
	found := []Running{}
	names := &runningNames{root: own}
	for _, pid := range pids {
		folder := proc + "/" + strconv.Itoa(pid)
		mount, err := os.Readlink(folder + "/ns/mnt")
		if err != nil || seen[mount] {
			continue
		}
		seen[mount] = true // one look at each mount namespace
		if _, err := os.Readlink(folder + "/exe"); errors.Is(err, fs.ErrNotExist) {
			continue // no program: a part of the kernel. "kdevtmpfs" has a root of its own
		}
		root, err := os.Stat(folder + "/root")
		if err != nil || rootErr != nil || os.SameFile(ownRoot, root) {
			continue // the same root as ours: not a container
		}
		found = append(found, Running{Name: names.of(folder, pid), Pid: pid, Root: folder + "/root", Layer: ownLayer(folder)})
	}
	return found
}

// upperFolder finds the top layer in the options of an overlayfs mount.
var upperFolder = regexp.MustCompile(`(?:^|[ ,])upperdir=([^, ]+)`)

// ownLayer reads which folder a container writes to from the mounts of one of its
// processes, whose /proc folder is given: "36 35 0:61 / / rw - overlay overlay
// rw,lowerdir=...,upperdir=/var/lib/...". The fifth field is where it is mounted.
func ownLayer(folder string) string {
	data, err := os.ReadFile(folder + "/mountinfo")
	if err != nil {
		return ""
	}
	layer := ""
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) < 5 || fields[4] != "/" {
			continue
		}
		layer = "" // a later mount on the same place hides the one before
		if match := upperFolder.FindStringSubmatch(line); match != nil {
			layer = match[1]
		}
	}
	return layer
}

// How each runtime puts the container into the process's control group.
var (
	dockerGroup = regexp.MustCompile(`docker[-/]([0-9a-f]{64})`)
	podmanGroup = regexp.MustCompile(`libpod-([0-9a-f]{64})`)
	incusGroup  = regexp.MustCompile(`(?:lxc|incus)\.payload\.([^/.]+)`)
	otherGroup  = regexp.MustCompile(`(?:crio|cri-containerd|nerdctl)-([0-9a-f]{64})`)

	// Kubernetes with its "cgroupfs" driver: ".../kubepods/burstable/pod<number>/<container>".
	kubernetesGroup = regexp.MustCompile(`/kubepods/(?:[^/\n]+/)*([0-9a-f]{64})`)
)

// runningNames names the running containers, reading containerd's records once
// for all of them. root is "/" except in tests.
type runningNames struct {
	root string
	pods map[string]string // container -> pod, from containerd; nil until read
}

// of says what the container of the process in a /proc folder is, from its
// control group and the records of what runs it.
func (n *runningNames) of(folder string, pid int) string {
	data, _ := os.ReadFile(folder + "/cgroup")
	group := string(data)
	if match := dockerGroup.FindStringSubmatch(group); match != nil {
		if name := dockerContainerName(n.root, match[1]); name != "" {
			return "Docker container " + name
		}
		return "Docker container " + short(match[1])
	}
	if match := podmanGroup.FindStringSubmatch(group); match != nil {
		return "Podman container " + podmanContainerName(n.root, match[1])
	}
	if match := incusGroup.FindStringSubmatch(group); match != nil {
		return "Incus container " + match[1]
	}
	match := otherGroup.FindStringSubmatch(group)
	if match == nil {
		match = kubernetesGroup.FindStringSubmatch(group)
	}
	if match != nil {
		if pod := n.pod(match[1], folder, group); pod != "" {
			return "Kubernetes pod " + pod + " (container " + short(match[1]) + ")"
		}
		return "container " + short(match[1])
	}
	return "container (process " + strconv.Itoa(pid) + ")"
}

// pod names the Kubernetes pod of a container, "" if it is not in one or the
// name is not known. containerd's records have every pod. Without them (CRI-O),
// the container's own files usually say.
func (n *runningNames) pod(id, folder, group string) string {
	if n.pods == nil {
		n.pods = containerdPods(n.root)
	}
	if pod := n.pods[id]; pod != "" {
		return pod
	}
	if strings.Contains(group, "kubepods") {
		return kubernetesPod(folder + "/root")
	}
	return ""
}

// searchDomain finds the namespace in a pod's resolv.conf: Kubernetes puts
// "<namespace>.svc.cluster.local" first among the search domains.
var searchDomain = regexp.MustCompile(`(?m)^search\s+([a-z0-9-]+)\.svc\.`)

// kubernetesPod names a Kubernetes pod from inside a container of it, with no
// call to the cluster: the pod's host name is the pod's name, and its
// namespace is in its DNS search list. "" if either is not there, as in a pod
// on the machine's own network or with DNS settings of its own.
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
// Whoever runs the container controls these files and can change them while
// we look, so they are opened without leaving the container (see
// regularfile.OpenWithin).
func readFromRunning(root, path string) []byte {
	data, err := regularfile.ReadWithin(root, path, maxSmallFile)
	if err != nil {
		return nil
	}
	return data
}

// podmanContainerName reads a Podman container's name, or gives the start of
// its number if it is not in a list.
func podmanContainerName(root, id string) string {
	for _, base := range storageBases(root) {
		for _, container := range storageList(root, base, "overlay-containers", "containers.json") {
			if container.ID == id {
				return container.label()
			}
		}
	}
	return short(id)
}
