package hostscan

// This file says which container or image each readiness part is in
// (host/containers).

import (
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

// mountContainers mounts the stopped containers and gives the folders the
// disk search is to start from.
func mountContainers(report *hostreport.Report) (starts []string, mounted []containers.Mounted, release func()) {
	mounted, failed, release := containers.MountStopped()
	for _, f := range failed {
		report.Problems = append(report.Problems, "Incus container not searched (if it is running, its files are mounted where Clavesight cannot reach them): "+f)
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
// containers' own places. Every string is looked at, so that every mention
// changes, in the fields that are not saved too: later steps of the scan
// read some of those.
func renameMounted(report *hostreport.Report, mounted []containers.Mounted) {
	if len(mounted) == 0 {
		return
	}
	pairs := []string{}
	// Longest first, so ".../1" does not also change ".../10".
	for i := len(mounted) - 1; i >= 0; i-- {
		pairs = append(pairs, mounted[i].Folder+"/", mounted[i].Path()+"/")
	}
	replaceStrings(reflect.ValueOf(report).Elem(), strings.NewReplacer(pairs...))
	// The folders searched were "/" and the mounts: say just "/".
	if report.DiskSearch != nil {
		report.DiskSearch.Started = []string{"/"}
	}
}

// replaceStrings applies replacer to every string value holds, however
// deeply, changing them in place. value must be settable. Unexported fields
// are left alone (the report has none of its own; time.Time's hold no
// text).
func replaceStrings(value reflect.Value, replacer *strings.Replacer) {
	switch value.Kind() {
	case reflect.String:
		value.SetString(replacer.Replace(value.String()))
	case reflect.Pointer:
		if !value.IsNil() {
			replaceStrings(value.Elem(), replacer)
		}
	case reflect.Interface:
		if !value.IsNil() {
			held := settableCopy(value.Elem())
			replaceStrings(held, replacer)
			value.Set(held)
		}
	case reflect.Struct:
		for i := range value.NumField() {
			if field := value.Field(i); field.CanSet() {
				replaceStrings(field, replacer)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range value.Len() {
			replaceStrings(value.Index(i), replacer)
		}
	case reflect.Map:
		if value.IsNil() {
			return
		}
		// A map's keys and values cannot be changed where they are, and
		// a key may change too: build the map again.
		renamed := reflect.MakeMapWithSize(value.Type(), value.Len())
		for entry := value.MapRange(); entry.Next(); {
			key, held := settableCopy(entry.Key()), settableCopy(entry.Value())
			replaceStrings(key, replacer)
			replaceStrings(held, replacer)
			renamed.SetMapIndex(key, held)
		}
		value.Set(renamed)
	}
}

// settableCopy is a copy of value that can be changed.
func settableCopy(value reflect.Value) reflect.Value {
	copied := reflect.New(value.Type()).Elem()
	copied.Set(value)
	return copied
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
	for _, finder := range subjects.Finders {
		reader := collectors.Asked(finder)
		if files, ok := reader.(subject.Filed); ok {
			for _, path := range files.Files(report) {
				add(path)
			}
		}
		if folders, ok := reader.(subject.Folders); ok {
			for _, path := range folders.Folders(report) {
				add(path)
			}
		}
	}
	for _, s := range subjects.Hosts { // the subjects' files (the SSH server and client, the VPN settings...)
		if pathed, ok := s.(subject.Pathed); ok {
			for _, path := range pathed.Paths(report) {
				add(path)
			}
		}
	}
	if report.Running != nil {
		for _, r := range report.Running.Replaced {
			add(r.Path)
		}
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
		recorded := hostreport.ContainerImage{Name: image.Name, Layers: image.Layers, Container: image.Container}
		for level, folder := range image.Layers {
			for _, path := range paths {
				inside, found := strings.CutPrefix(path, folder+"/")
				if !found {
					continue
				}
				// Hidden if a later layer has a newer copy, or deleted it or a
				// folder it is in.
				if containers.Hidden(inRoot(root, "/"), folder, image.Layers[level+1:], inside) && !slices.Contains(recorded.Hidden, path) {
					recorded.Hidden = append(recorded.Hidden, path)
				}
			}
		}
		for _, s := range subjects.Hosts { // the files that are there and not read
			if unused, ok := s.(subject.Unused); ok {
				for _, path := range unused.UnusedIn(report, image.Name, image.Layers) {
					if !slices.Contains(recorded.Hidden, path) {
						recorded.Hidden = append(recorded.Hidden, path)
					}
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
	for _, finder := range subjects.Finders {
		if items, ok := collectors.Asked(finder).(subject.Folders); ok {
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
