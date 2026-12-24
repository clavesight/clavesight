package opensslsettings

// The openssl.cnf of images and containers. There is no one place to look: each
// OpenSSL says where its own is, that name can lead through links, and any layer of
// an image can replace the file. It is looked for in two ways:
//
//   - in the files of each image, for what a container made from it would read
//     (Collect). This is what the image's own answer rests on, and it covers
//     containers that are not running;
//   - as each running container sees it (addOwnConfigs), which also finds a file
//     that was mounted over the image's, or changed since.
//
// Only a file with settings for every TLS connection is kept.

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Pathed = Subject{}

const configName = "openssl.cnf"

// Collect reads the openssl.cnf of each image that has an OpenSSL, once the disk
// search has found those. (The files that running programs name are read later, in
// MarkStarted.)
func (Subject) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	libraries := containerOpenSSLs(report)
	if len(libraries) == 0 {
		return
	}
	reader := &imageReader{report: report, root: root, seen: map[string]bool{}}
	paths := []string{}
	for _, library := range libraries {
		paths = append(paths, library.Path)
	}
	images := containers.Read(root).ImagesWith(paths)
	for _, image := range images {
		for _, library := range libraries {
			if !image.Container && slices.Contains(image.Layers, containers.Top(library.Path)) {
				reader.read(image, path.Join(library.ConfigFolder, configName))
			}
		}
	}
	// The files that a container has written itself hold its openssl.cnf only if it
	// was changed there, and its OpenSSL is in its image, so all the places are
	// tried: the names, and where links in the images led.
	for _, image := range images {
		if image.Container {
			for _, name := range slices.Clone(reader.places) {
				reader.read(image, name)
			}
		}
	}
}

// containerOpenSSLs are the OpenSSL libraries found in images and containers that
// say where their configuration is.
func containerOpenSSLs(report *hostreport.Report) []softwarereport.Library {
	found := []softwarereport.Library{}
	for _, library := range report.Libraries {
		if library.Name == "OpenSSL" && library.ConfigFolder != "" && containers.Top(library.Path) != "" {
			found = append(found, library)
		}
	}
	return found
}

// imageReader reads openssl.cnf from images, each file once: images share layers.
type imageReader struct {
	report *hostreport.Report
	root   string
	seen   map[string]bool
	places []string // the names looked for, and those that links in folders led to
}

// read reads the file that a container made from the image would find under a name.
func (r *imageReader) read(image containers.Image, name string) {
	r.place(name)
	view := image.View(r.root)
	// The report has the place of the name, and not of what it leads to: a layer
	// above can replace the link and leave the other file, which is then unused.
	place, real := view.Place(name), view.Locate(name)
	if place == "" {
		return
	}
	at := filepath.ToSlash(place)
	if !rootfs.OwnMachine(r.root) {
		at = strings.TrimPrefix(at, filepath.ToSlash(filepath.Clean(r.root)))
	}
	// A file mounted into a container is outside its folders. Its place here says
	// nothing of who uses it, so the container is named, and each that has it.
	container := ""
	if containers.Top(at) == "" {
		container, at = image.ContainerName(), name
	}
	if r.seen[container+place] {
		return
	}
	r.seen[container+place] = true
	config, err := sysconfig.ReadOpenSSLConfigAt(real, at)
	if err != nil && !os.IsNotExist(err) {
		r.report.Problems = append(r.report.Problems, "could not read `"+configName+"`: "+err.Error())
	}
	if config == nil {
		return
	}
	r.place(strings.TrimPrefix(at, containers.Top(at)))
	if settings := config.DefaultSettings(); len(settings) > 0 {
		r.report.ContainerOpenSSLConfigs = append(r.report.ContainerOpenSSLConfigs,
			opensslreport.ContainerConfig{Path: at, Container: container, Programs: []string{}, DefaultSettings: settings})
	}
}

// place remembers a name inside an image, once.
func (r *imageReader) place(name string) {
	if !slices.Contains(r.places, name) {
		r.places = append(r.places, name)
	}
}

// addOwnConfigs adds the openssl.cnf that the programs of a running container read,
// unless it is an image's file, which is in the report by then. A program that was
// started with OPENSSL_CONF does not read it, nor does it matter to one that has
// only OpenSSL's cryptography loaded and not its TLS.
func addOwnConfigs(report *hostreport.Report, container subject.StartedContainer) {
	folders := map[string]string{} // by the library's path in the container
	users := map[string][]string{} // by the name of the openssl.cnf
	for _, process := range container.Result.Processes {
		used := processreport.Program{Files: process.Files}
		if process.Settings[configVariable] != "" || !used.Uses("libssl") {
			continue
		}
		for _, file := range process.Files {
			if !(processreport.Program{Files: []string{file}}).Uses("libcrypto") {
				continue
			}
			folder, known := folders[file]
			if !known {
				folder = configFolder(report, container, file)
				folders[file] = folder
			}
			name := path.Join(folder, configName)
			if folder != "" && !slices.Contains(users[name], process.Called()) {
				users[name] = append(users[name], process.Called())
			}
		}
	}
	names := []string{}
	for name := range users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		view := containers.Rooted(container.Root)
		real := view.Locate(name)
		inside := strings.TrimPrefix(filepath.ToSlash(view.Place(name)), filepath.ToSlash(container.Root))
		if slices.ContainsFunc(report.ContainerOpenSSLConfigs, func(c opensslreport.ContainerConfig) bool {
			return c.Container == "" && container.Is(inside, c.Path)
		}) {
			continue
		}
		config, err := sysconfig.ReadOpenSSLConfigAt(real, name)
		if err != nil || config == nil || len(config.DefaultSettings()) == 0 {
			continue
		}
		sort.Strings(users[name])
		// One mounted into it is in the report by now, without its programs.
		if i := slices.IndexFunc(report.ContainerOpenSSLConfigs, func(c opensslreport.ContainerConfig) bool {
			return c.Container == container.Name && c.Path == name
		}); i >= 0 {
			report.ContainerOpenSSLConfigs[i].Programs = users[name]
			continue
		}
		report.ContainerOpenSSLConfigs = append(report.ContainerOpenSSLConfigs, opensslreport.ContainerConfig{
			Path: name, Container: container.Name, Programs: users[name], DefaultSettings: config.DefaultSettings()})
	}
}

// configFolder gives the folder that a container's libcrypto looks for openssl.cnf
// in, "" if it is not known. The disk search has usually read the library already.
func configFolder(report *hostreport.Report, container subject.StartedContainer, file string) string {
	for _, library := range containerOpenSSLs(report) {
		if container.Is(file, library.Path) {
			return library.ConfigFolder
		}
	}
	found, isIt, err := libfiles.Identify(rootfs.Locate(container.Root, file))
	if err != nil || !isIt || found.Name != "OpenSSL" {
		return ""
	}
	return found.OpenSSLDir
}

// Paths are the files in images: the scan says which image each is in, and whether
// a layer above hides it (subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if c.Container == "" {
			paths = append(paths, c.Path)
		}
	}
	return paths
}

// containerParts gives a part for each file that rules post-quantum key exchange
// out.
func containerParts(report *hostreport.Report) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range report.ContainerOpenSSLConfigs {
		restriction, found := sysconfig.Restricts(c.DefaultSettings)
		if !found {
			continue
		}
		what := "OpenSSL configuration"
		if c.Container != "" {
			what = configOf(c.Programs, c.Container)
		}
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "OpenSSL configuration", What: what, Path: c.Path, Item: c.Container,
			PostQuantum: hostreport.ReadyNo, Why: restriction.Why + ", for programs that do not set their own" + subject.ToFix(report.Trust, "remove the line, or "+restriction.Fix)})
	}
	return parts
}

// containerProperties gives a property of the machine for each of them, in the CBOM.
func containerProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, c := range report.ContainerOpenSSLConfigs {
		if restriction, found := sysconfig.Restricts(c.DefaultSettings); found {
			properties = append(properties, subject.Property{Name: "clavesight:openssl-container-config", Value: c.Path + inContainer(c.Container) + ": " + restriction.Why})
		}
	}
	return properties
}
