package hostscan

// This file says which container or image each readiness part is in
// (host/containers).

import (
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/host/containers"
)

// mountContainers mounts the stopped containers and gives the folders the
// disk search is to start from.
func mountContainers(report *Report) (starts []string, mounted []containers.Mounted, release func()) {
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
func renameMounted(report *Report, mounted []containers.Mounted) {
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
	renamed := &Report{}
	if json.Unmarshal([]byte(strings.NewReplacer(pairs...).Replace(string(data))), renamed) != nil {
		return
	}
	// The folders searched were "/" and the mounts: say just "/".
	if renamed.DiskSearch != nil {
		renamed.DiskSearch.Started = []string{"/"}
	}
	*report = *renamed
}

// ContainerFolder is a folder holding a container's or image's files.
type ContainerFolder struct {
	Folder string `json:"folder"`
	Is     string `json:"is"` // for example "Docker image alpine:latest"
}

// ImageReadiness is one image's (or container's) own answer, from the
// files found in it. Settings inside it are not read, and nothing says
// what runs in it.
type ImageReadiness struct {
	Name  string   `json:"name"`
	TLS   string   `json:"tls"`
	SSH   string   `json:"ssh"`
	Parts []PQPart `json:"parts"`
}

// imageAnswers judges each image on the parts a container made from it
// would see.
func imageAnswers(parts []PQPart, names *containers.Names, root string) []ImageReadiness {
	images := append([]containers.Image{}, names.Images...)
	// Incus containers are not in a list: each is a single folder, known
	// from the paths found in it.
	listed := map[string]bool{}
	for _, part := range parts {
		folder, is := names.Of(part.Path)
		if strings.Contains(is, "Incus container") && !listed[folder] {
			listed[folder] = true
			images = append(images, containers.Image{Name: is, Layers: []string{folder}})
		}
	}

	result := []ImageReadiness{}
	for _, image := range images {
		own := []PQPart{}
		for level, folder := range image.Layers {
			for _, part := range parts {
				inside, found := strings.CutPrefix(part.Path, folder+"/")
				if !found {
					continue
				}
				// Hidden if a later layer has anything at the same place: a
				// newer copy, or the marker that it was deleted.
				hidden := slices.ContainsFunc(image.Layers[level+1:], func(above string) bool {
					_, err := os.Lstat(inRoot(root, above+"/"+inside))
					return err == nil
				})
				if !hidden {
					part.Path, part.In = "/"+inside, ""
					// Within its image it is not "bundled": it may well be the
					// image's own system library.
					part.Why = strings.Replace(part.Why, bundledNote, "", 1)
					own = append(own, part)
				}
			}
		}
		// A container with no TLS or SSH files of its own says nothing.
		if len(own) == 0 && strings.HasSuffix(image.Name, "(its own files)") {
			continue
		}
		result = append(result, ImageReadiness{Name: image.Name, Parts: own,
			TLS: overall(own, "TLS", false), SSH: overall(own, "SSH", false)})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// nameContainers fills in each part's In, and lists the folders for every
// find, so any path in the report can be looked up.
func nameContainers(report *Report, root string) {
	if runtime.GOOS == "windows" {
		return
	}
	names := containers.Read(root)
	folders := map[string]string{}
	look := func(path string) string {
		folder, is := names.Of(path)
		if is != "" {
			folders[folder] = is
		}
		return is
	}
	for _, l := range report.Libraries {
		look(l.Path)
	}
	for _, g := range report.GoPrograms {
		look(g.Path)
	}
	for _, j := range report.Java {
		look(j.Path + "/")
	}
	for _, l := range report.JavaLibraries {
		look(l.Archive)
	}
	if report.PQReadiness != nil {
		for i := range report.PQReadiness.Parts {
			part := &report.PQReadiness.Parts[i]
			if is := look(part.Path); is != "" {
				part.In = is // not for a certificate in a running container, which has its own
			}
		}
	}
	if report.PQReadiness != nil {
		report.PQReadiness.Images = imageAnswers(report.PQReadiness.Parts, names, root)
	}
	for folder, is := range folders {
		report.ContainerFolders = append(report.ContainerFolders, ContainerFolder{Folder: folder, Is: is})
	}
	sort.Slice(report.ContainerFolders, func(i, j int) bool { return report.ContainerFolders[i].Folder < report.ContainerFolders[j].Folder })
}
