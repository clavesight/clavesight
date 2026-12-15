package hostscan

// This file says which container or image each readiness part is in
// (host/containers).

import (
	"encoding/json"
	"github.com/clavesight/clavesight/internal/subject"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// mountContainers mounts the stopped containers and gives the folders the
// disk search is to start from.
func mountContainers(report *hostreport.Report) (starts []string, mounted []containers.Mounted, release func()) {
	mounted, failed, release := containers.MountStopped()
	for _, f := range failed {
		report.Problems = append(report.Problems, "Incus container not searched (if it is running, its files are mounted where clavesight cannot reach them): "+f)
	}
	if len(mounted) == 0 {
		return nil, nil, release
	}
	starts = []string{"/"}
	names := []string{}
	for _, m := range mounted {
		starts = append(starts, m.Folder)
		names = append(names, m.Container)
	}
	report.Notes = append(report.Notes,
		"Incus containers not running were mounted read-only to search them: "+strings.Join(names, ", ")+".")
	return starts, mounted, release
}

// renameMounted replaces the temporary mount folders in the report with the
// containers' own places. The report is rewritten as text, so that every
// mention changes.
func renameMounted(report *hostreport.Report, mounted []containers.Mounted) {
	if len(mounted) == 0 {
		return
	}
	data, err := json.Marshal(report)
	if err != nil {
		return
	}
	pairs := []string{}
	// Longest first, so ".../1" does not also change ".../10".
	for i := len(mounted) - 1; i >= 0; i-- {
		pairs = append(pairs, mounted[i].Folder+"/", mounted[i].Path()+"/")
	}
	renamed := &hostreport.Report{}
	if json.Unmarshal([]byte(strings.NewReplacer(pairs...).Replace(string(data))), renamed) != nil {
		return
	}
	// The folders searched were "/" and the mounts: say just "/".
	if renamed.DiskSearch != nil {
		renamed.DiskSearch.Started = []string{"/"}
	}
	*report = *renamed
}

// findPaths are the files and folders of the report that may be in a
// container or image.
func findPaths(report *hostreport.Report) []string {
	paths := []string{}
	add := func(path string) {
		if path != "" {
			paths = append(paths, path)
		}
	}
	for _, finder := range list.Finders() {
		for _, path := range finder.Files(report) {
			add(path)
		}
		if folders, ok := finder.(subject.Folders); ok {
			for _, path := range folders.Folders(report) {
				add(path)
			}
		}
	}
	for _, s := range report.SSHServers {
		add(s.Path)
	}
	for _, c := range report.SSHClients {
		add(c.Path)
	}
	if report.Running != nil {
		for _, r := range report.Running.Replaced {
			add(r.Path)
		}
	}
	if report.DiskEncryption != nil {
		for _, v := range report.DiskEncryption.Volumes {
			add(v.Device)
		}
	}
	if report.VPN != nil {
		for _, c := range report.VPN.IPsec {
			add(c.File)
		}
		for _, t := range report.VPN.WireGuard {
			add(t.File)
		}
		for _, path := range report.VPN.NotRead {
			add(path)
		}
	}
	for _, c := range report.Certificates {
		add(c.Store)
	}
	return paths
}

// recordImages records each image's layers, and which of the report's
// files in them a container made from it would not see.
func recordImages(report *hostreport.Report, names *containers.Names, root string) {
	paths := findPaths(report)
	images := append([]containers.Image{}, names.Images...)
	// Incus containers are not in a list: each is a single folder, known
	// from the paths found in it.
	listed := map[string]bool{}
	for _, path := range paths {
		folder, is := names.Of(path)
		if strings.Contains(is, "Incus container") && !listed[folder] {
			listed[folder] = true
			images = append(images, containers.Image{Name: is, Layers: []string{folder}})
		}
	}

	if report.ReadinessFacts == nil {
		report.ReadinessFacts = &hostreport.ReadinessFacts{Files: []hostreport.FileUse{}}
	}
	report.ReadinessFacts.Images = nil
	for _, image := range images {
		recorded := hostreport.ContainerImage{Name: image.Name, Layers: image.Layers}
		for level, folder := range image.Layers {
			for _, path := range paths {
				inside, found := strings.CutPrefix(path, folder+"/")
				if !found {
					continue
				}
				// Hidden if a later layer has anything at the same place: a
				// newer copy, or the marker that it was deleted.
				hidden := slices.ContainsFunc(image.Layers[level+1:], func(above string) bool {
					_, err := os.Lstat(inRoot(root, above+"/"+inside))
					return err == nil
				})
				if hidden && !slices.Contains(recorded.Hidden, path) {
					recorded.Hidden = append(recorded.Hidden, path)
				}
			}
		}
		report.ReadinessFacts.Images = append(report.ReadinessFacts.Images, recorded)
	}
}

// nameContainers lists the container folders for every find, so any path in
// the report can be looked up, and records the images.
func nameContainers(report *hostreport.Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	names := containers.Read(root)
	folders := map[string]string{}
	for _, path := range findPaths(report) {
		if folder, is := names.Of(path); is != "" {
			folders[folder] = is
		}
	}
	// An item that is a folder (a Java installation) can be a whole layer
	// folder.
	for _, finder := range list.Finders() {
		if items, ok := finder.(subject.Folders); ok {
			for _, path := range items.Folders(report) {
				if folder, is := names.Of(path + "/"); is != "" {
					folders[folder] = is
				}
			}
		}
	}
	recordImages(report, names, root)
	for folder, is := range folders {
		report.ContainerFolders = append(report.ContainerFolders, hostreport.ContainerFolder{Folder: folder, Is: is})
	}
	sort.Slice(report.ContainerFolders, func(i, j int) bool { return report.ContainerFolders[i].Folder < report.ContainerFolders[j].Folder })
}
