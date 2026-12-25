package readiness

// Which images a part is in, as the report shows it beside the part's path.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

const (
	layerOf         = "a layer of "       // how a folder of containerd's is described
	containerdImage = "containerd image " // and how its images are named
	notUsed         = "; not used there"
)

// whereUsed says which container or image a path is in, "" for none.
//
// An image is made of layers, which others share. One that is made from another can
// replace a file of its, delete it or read a different one, and the layer still holds the
// file. Such an image is left out: whoever reads the report would mend the wrong one. If no
// image uses the file, all of them are named and it says so.
func whereUsed(report *hostreport.Report, path string) string {
	folder := containerFolder(report.ContainerFolders, path)
	if report.ReadinessFacts == nil {
		return folder.Is
	}
	users, others := []string{}, 0
	for _, image := range report.ReadinessFacts.Images {
		switch {
		case !slices.Contains(image.Layers, folder.Folder):
		case image.Container:
			return folder.Is // a container's own files, which no image shares
		case slices.Contains(image.Hidden, path):
			others++
		case !slices.Contains(users, image.Name):
			users = append(users, image.Name)
		}
	}
	switch {
	case others == 0:
		return folder.Is
	case len(users) == 0:
		return folder.Is + notUsed
	}
	return describeImages(users, strings.HasPrefix(folder.Is, layerOf))
}

// describeImages names images in the words that the scan has for a folder, a few at most.
// layer is for containerd's.
func describeImages(names []string, layer bool) string {
	if !layer {
		return containerpaths.ListNames(names)
	}
	for i := range names {
		names[i] = strings.TrimPrefix(names[i], containerdImage)
	}
	containerpaths.SortNames(names)
	switch {
	case len(names) == 1:
		return layerOf + "image " + names[0]
	case len(names) > containerpaths.MaxNames:
		return layerOf + "images " + strings.Join(names[:containerpaths.MaxNames], ", ") + " and others"
	}
	return layerOf + "images " + strings.Join(names, ", ")
}

// containerFolder is the innermost of the report's container folders that holds a path,
// an empty one for none.
func containerFolder(folders []hostreport.ContainerFolder, path string) hostreport.ContainerFolder {
	found := hostreport.ContainerFolder{}
	for _, f := range folders {
		if len(f.Folder) > len(found.Folder) && strings.HasPrefix(path, f.Folder+"/") {
			found = f
		}
	}
	return found
}
