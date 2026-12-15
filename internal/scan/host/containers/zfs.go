package containers

// This file finds Incus containers stored on ZFS whose files are not
// mounted (stopped ones), so the disk search can see them as it sees
// Docker's. zfs_linux.go mounts each one read-only for the scan.

import (
	"regexp"
	"strings"
)

// Dataset is one container's ZFS dataset.
type Dataset struct {
	Name      string // for example "tank/incus/containers/web1"
	Container string // "web1" (with the project in front: "proj_web1")
	Pool      string // the part before "/containers/", "/" written as "-"
	Legacy    bool   // mounted by "mount" rather than by ZFS itself
	Mounted   bool
}

// Path is where the container's files are said to be in the report: the
// place Incus would have them, which names.go recognises.
func (d Dataset) Path() string {
	return "/var/lib/incus/storage-pools/" + d.Pool + "/containers/" + d.Container
}

var containerDataset = regexp.MustCompile(`^(.+)/containers/([A-Za-z0-9_][A-Za-z0-9_.-]*)$`)

// parseDatasets reads "zfs list -H -t filesystem -o name,mountpoint,mounted".
func parseDatasets(output string) []Dataset {
	found := []Dataset{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			continue
		}
		match := containerDataset.FindStringSubmatch(fields[0])
		// Incus keeps deleted ones under ".../deleted/containers/".
		if match == nil || strings.HasSuffix(match[1], "/deleted") {
			continue
		}
		found = append(found, Dataset{Name: fields[0], Container: match[2],
			Pool: strings.ReplaceAll(match[1], "/", "-"), Legacy: fields[1] == "legacy", Mounted: fields[2] == "yes"})
	}
	return found
}
