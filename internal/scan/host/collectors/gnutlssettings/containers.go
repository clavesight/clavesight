package gnutlssettings

// The system's own settings file of images and containers. GnuTLS offers post-quantum
// key exchange only where a setting asks for it, so the file decides whether an image's
// GnuTLS is ready, and most have none.
//
// A container has its image's file unless it was changed there or another is mounted over
// it. A container that deleted its image's file is not noticed.

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/gnutlssettings"
)

// copiesInImages are the copies of GnuTLS that the disk search found in images and
// containers, by their path on this machine.
func copiesInImages(report *hostreport.Report) []string {
	paths := []string{}
	for _, library := range report.Libraries {
		if library.Name == "GnuTLS" && containerpaths.Top(library.Path) != "" {
			paths = append(paths, library.Path)
		}
	}
	return paths
}

// inside is a file's place in its container, for one in an image or a container.
func inside(file string) string { return strings.TrimPrefix(file, containerpaths.Top(file)) }

// collectImages reads the file of each image that has GnuTLS, and of each container,
// running or not, that has its own. root is "/" except in tests.
func collectImages(report *hostreport.Report, root string) {
	report.ContainerGnuTLSConfigs = []gnutlsreport.InContainers{}
	paths := copiesInImages(report)
	if len(paths) == 0 {
		return
	}
	for _, image := range containers.Read(root).ImagesWith(paths) {
		view := image.View(root)
		copies := slices.DeleteFunc(slices.Clone(paths), func(file string) bool {
			top := containerpaths.Top(file)
			return !slices.Contains(image.Layers, top) && !slices.Contains(image.Below, top) ||
				onMachine(root, view.Locate(inside(file))) != file // replaced or deleted above
		})
		if len(copies) == 0 {
			continue
		}
		name, place := systemsOwn(view)
		if place == "" {
			continue
		}
		config := readPlace(place)
		config.SystemDefault = usesPolicy(view)
		at := onMachine(root, place)
		switch top := containerpaths.Top(at); {
		case !image.Container && top != "":
			addImage(report, at, image.Layers, config)
		case image.Container && !slices.Contains(image.Below, top):
			config.Path, config.Container, config.Libraries = name, image.ContainerName(), copies
			report.ContainerGnuTLSConfigs = append(report.ContainerGnuTLSConfigs, config)
		}
	}
}

// addImage notes that an image with these layers reads the file at a path on this machine.
// Images made from one another share it, so it is in the report once.
func addImage(report *hostreport.Report, at string, layers []string, config gnutlsreport.InContainers) {
	i := slices.IndexFunc(report.ContainerGnuTLSConfigs, func(c gnutlsreport.InContainers) bool {
		return c.Container == "" && c.Path == at && c.SystemDefault == config.SystemDefault
	})
	if i < 0 {
		i, config.Path = len(report.ContainerGnuTLSConfigs), at
		report.ContainerGnuTLSConfigs = append(report.ContainerGnuTLSConfigs, config)
	}
	c := &report.ContainerGnuTLSConfigs[i]
	c.Images = append(c.Images, layers)
}

// addRunning reads the file of a running container as its programs see it, unless it is an
// image's. This also finds what is mounted where the container's records do not say so.
func addRunning(report *hostreport.Report, container subject.StartedContainer) {
	view := containers.Rooted(container.Root)
	name, place := systemsOwn(view)
	if place == "" || slices.ContainsFunc(report.ContainerGnuTLSConfigs, func(c gnutlsreport.InContainers) bool {
		return c.Container == "" && container.Is(name, c.Path)
	}) {
		return
	}
	config := readPlace(place)
	config.Path, config.Container, config.SystemDefault = name, container.Name, usesPolicy(view)
	for _, file := range copiesInImages(report) {
		if container.Is(inside(file), file) {
			config.Libraries = append(config.Libraries, file)
		}
	}
	if len(config.Libraries) == 0 {
		return
	}
	for _, process := range container.Result.Processes {
		uses := processreport.Program{Files: process.Files}.Uses("libgnutls")
		if uses && process.Settings[gnutlssettings.ConfigVariable] == "" && !slices.Contains(config.Programs, process.Called()) {
			config.Programs = append(config.Programs, process.Called())
		}
	}
	slices.Sort(config.Programs)
	// One that the container's records explain is in the report by now, without its programs.
	report.ContainerGnuTLSConfigs = slices.DeleteFunc(report.ContainerGnuTLSConfigs, func(c gnutlsreport.InContainers) bool {
		return c.Container == container.Name
	})
	report.ContainerGnuTLSConfigs = append(report.ContainerGnuTLSConfigs, config)
}

// systemsOwn finds the file that GnuTLS reads in a container: its name there, all links
// followed, and where that is on this machine. Both are "" if there is none. Where there is
// a crypto policy it is the policy's, as with Red Hat's and Fedora's own GnuTLS.
func systemsOwn(view *containers.View) (name, place string) {
	for _, file := range append([]string{policyfiles.GnuTLSFile}, systemFiles...) {
		if name, place := view.Leads(file); place != "" {
			return name, place
		}
	}
	return "", ""
}

// usesPolicy says whether the GnuTLS there is one that uses the crypto policy's list, as
// systemDefault does for the machine.
func usesPolicy(view *containers.View) bool {
	_, place := view.Leads(policyfiles.GnuTLSFile)
	return place != ""
}

// readPlace reads the file at a place on this machine. The caller says whose it is.
func readPlace(place string) gnutlsreport.InContainers {
	config := gnutlsreport.InContainers{Images: [][]string{}, Libraries: []string{}, Programs: []string{}, Settings: []string{}}
	if data, err := regularfile.Read(place); err == nil {
		config.Read, config.Settings = true, settingsIn(string(data))
	}
	return config
}

// onMachine gives a place under root as the machine's own path.
func onMachine(root, place string) string {
	if place == "" || rootfs.OwnMachine(root) {
		return filepath.ToSlash(place)
	}
	return strings.TrimPrefix(filepath.ToSlash(place), filepath.ToSlash(filepath.Clean(root)))
}
