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
// Either way the files that it includes are read too. Only a file with settings for
// every TLS connection is kept, and each that has some is an entry of its own: an
// image can add a file to a folder that the openssl.cnf of the image below it
// includes, which says nothing of other images made from that one.

import (
	"cmp"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

const configName = "openssl.cnf"

// Collect reads the openssl.cnf of each image that has an OpenSSL, once the disk
// search has found those. (The files that running programs name are read later, in
// MarkStarted.)
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	libraries := containerOpenSSLs(report)
	if len(libraries) == 0 {
		return
	}
	reader := &imageReader{report: report, root: root, seen: map[string]bool{}, read: map[string]bool{},
		used: map[string][]string{}, unsure: map[string]bool{}}
	paths := []string{}
	for _, library := range libraries {
		paths = append(paths, library.Path)
	}
	images := containers.Read(root).ImagesWith(paths)
	reader.images = images
	for _, image := range images {
		for _, library := range libraries {
			if !image.Container && slices.Contains(image.Layers, containerpaths.Top(library.Path)) {
				usual := path.Join(library.ConfigFolder, configName)
				name, sure := image.Start.OpenSSLConfig(usual)
				if name == usual {
					reader.place(usual)
				}
				if !sure {
					reader.unsure[imageKey(image)] = true
				}
				reader.readConfig(image, name)
			}
		}
	}
	// The files that a container has written itself hold its openssl.cnf only if it
	// was changed there, and its OpenSSL is in its image, so all the places are
	// tried: the names, and where links in the images led.
	for _, image := range images {
		if !image.Container {
			continue
		}
		if name, _ := image.Start.OpenSSLConfig(configName); name != configName { // it reads this one alone
			reader.readConfig(image, name)
			continue
		}
		for _, name := range slices.Clone(reader.places) {
			reader.readConfig(image, name)
		}
	}
	reader.markUnused(images)
}

// containerOpenSSLs are the OpenSSL libraries found in images and containers that
// say where their configuration is.
func containerOpenSSLs(report *hostreport.Report) []softwarereport.Library {
	found := []softwarereport.Library{}
	for _, library := range report.Libraries {
		if library.Name == "OpenSSL" && library.ConfigFolder != "" && containerpaths.Top(library.Path) != "" {
			found = append(found, library)
		}
	}
	return found
}

// imageReader reads openssl.cnf from images. Images share layers, and each file is
// in the report once.
type imageReader struct {
	report *hostreport.Report
	root   string
	images []containers.Image // and the containers
	read   map[string]bool    // what has been read, by its layers and its name there
	seen   map[string]bool    // the files that are in the report
	places []string           // the names looked for, and those that links in folders led to

	// used are the files with settings that each image's OpenSSL reads, by imageKey.
	// It has an entry for every image looked into. unsure are the images where that
	// may not be all of them, as something could not be read.
	used   map[string][]string
	unsure map[string]bool
}

// imageKey tells images apart. Several can have one name, or none, and one that only sets a
// variable has the layers of the image it was made from.
func imageKey(image containers.Image) string {
	return image.Name + "\n" + strings.Join(image.Layers, "\n")
}

// markUnused notes which images have a file and do not read it. An image can replace
// the link that led to it (Debian's /usr/lib/ssl/openssl.cnf is one to
// /etc/ssl/openssl.cnf), or the openssl.cnf that included it, and still hold the file
// in a layer below. It says nothing then of a container made from that image.
//
// An image that names a file in OPENSSL_CONF reads that one instead. (The programs of running
// containers can have been told otherwise: see MarkStarted.)
func (r *imageReader) markUnused(images []containers.Image) {
	for _, library := range r.report.Libraries {
		if library.Name != "OpenSSL" || library.ConfigFolder != "" {
			continue
		}
		for _, image := range images { // nobody knows what this one reads
			if slices.Contains(image.Layers, containerpaths.Top(library.Path)) {
				r.unsure[imageKey(image)] = true
			}
		}
	}
	for i := range r.report.ContainerOpenSSLConfigs {
		config := &r.report.ContainerOpenSSLConfigs[i]
		for _, image := range images {
			used, looked := r.used[imageKey(image)]
			if config.Container == "" && !image.Container && looked && !r.unsure[imageKey(image)] &&
				slices.Contains(image.Layers, containerpaths.Top(config.Path)) && !slices.Contains(used, config.Path) {
				config.UnusedIn = append(config.UnusedIn, containerpaths.Image{Name: image.Name, Layers: image.Layers})
			}
		}
	}
}

// readConfig reads the file that a container made from the image would find under a
// name, with those it includes. The name is "" if it reads none.
func (r *imageReader) readConfig(image containers.Image, name string) {
	view := image.View(r.root)
	variable, folder := image.Start.OpenSSLIncludes()
	key := strings.Join(append([]string{image.Name, name, variable, folder}, image.Layers...), "\n")
	if r.read[key] {
		return // two OpenSSLs of one image have the same
	}
	r.read[key] = true
	if _, looked := r.used[imageKey(image)]; !looked {
		r.used[imageKey(image)] = []string{} // looked into: it may read none
	}
	if name == "" {
		return
	}
	at, container := r.whereIs(image, view, name)
	if at == "" {
		return
	}
	config, err := sysconfig.ReadOpenSSLConfigIn(view, name, sysconfig.IncludesFrom{Variable: variable, Folder: folder})
	if err != nil && !os.IsNotExist(err) {
		r.addProblem("could not read `" + configName + "`: " + err.Error())
		r.unsure[imageKey(image)] = true
	}
	if config == nil {
		return
	}
	if container == "" && !image.Start.HasOpenSSLConf {
		r.place(strings.TrimPrefix(at, containerpaths.Top(at)))
	}
	addProblems(r.report, image.Name, config.Unread)
	if len(config.Unread) > 0 {
		r.unsure[imageKey(image)] = true
	}
	for _, file := range byFile(config) {
		at, container := r.whereIs(image, view, file.path)
		r.used[imageKey(image)] = append(r.used[imageKey(image)], at)
		if image.Container && image.Start.HasOpenSSLConf && at != "" && container == "" &&
			!slices.Contains(image.Layers, containerpaths.Top(at)) && !r.asItsImage(image, at) {
			// It is in the image, which does not read it: this container was told to.
			at, _ = view.Leads(file.path)
			container = image.ContainerName()
		}
		if at == "" || r.seen[container+"\n"+at] {
			continue
		}
		r.seen[container+"\n"+at] = true
		r.report.ContainerOpenSSLConfigs = append(r.report.ContainerOpenSSLConfigs,
			opensslreport.ContainerConfig{Path: at, Container: container, Programs: []string{}, DefaultSettings: file.settings})
	}
}

// asItsImage says whether the image that a container was made from reads this file too, so
// that naming the image says enough. at is the file's place on this machine.
//
// The image is known only by its layers, which another can have that only sets a variable.
// It is one that sets the same as the container; if none does, all of them have to read it.
func (r *imageReader) asItsImage(container containers.Image, at string) bool {
	chosen, _ := container.Start.OpenSSLConfig("")
	candidates, reading := 0, 0
	for _, image := range r.images {
		if image.Container || len(container.Below) == 0 || !slices.Equal(image.Layers, container.Below) {
			continue
		}
		reads := slices.Contains(r.used[imageKey(image)], at)
		if named, _ := image.Start.OpenSSLConfig(""); reads && image.Start.HasOpenSSLConf && named == chosen {
			return true
		}
		candidates++
		if reads {
			reading++
		}
	}
	return candidates > 0 && reading == candidates
}

// whereIs gives a file's place as the report has it, "" if it is not there. The
// place is that of the file the name leads to, and not of a link: the settings are the
// file's, and it can be in another layer, or mounted, where the image has only the link
// (Debian's /usr/lib/ssl/openssl.cnf is one to /etc/ssl/openssl.cnf). An image that
// replaces the link itself leaves the file unused: see markUnused.
//
// A file mounted into a container is outside its folders. Its place on this machine
// says nothing of who uses it, so its name in the container is given, with the
// container's own.
func (r *imageReader) whereIs(image containers.Image, view *containers.View, name string) (at, container string) {
	inside, place := view.Leads(name)
	if place == "" {
		return "", ""
	}
	at = filepath.ToSlash(place)
	if !rootfs.OwnMachine(r.root) {
		at = strings.TrimPrefix(at, filepath.ToSlash(filepath.Clean(r.root)))
	}
	if containerpaths.Top(at) == "" {
		return inside, image.ContainerName()
	}
	return at, ""
}

// addProblem adds a problem to the report, once: images share files.
func (r *imageReader) addProblem(problem string) {
	if !slices.Contains(r.report.Problems, problem) {
		r.report.Problems = append(r.report.Problems, problem)
	}
}

// addProblems adds what could not be read of the files that a configuration includes.
// container names where the file is, "" for this machine.
func addProblems(report *hostreport.Report, container string, unread []string) {
	for _, problem := range unread {
		if container != "" {
			problem = container + ": " + problem
		}
		if !slices.Contains(report.Problems, problem) {
			report.Problems = append(report.Problems, problem)
		}
	}
}

// fileSettings are the settings for every TLS connection that one file has.
type fileSettings struct {
	path     string
	settings []string
}

// byFile sorts a configuration's settings for every TLS connection by the file that
// has them: openssl.cnf itself, or one that it includes.
func byFile(config *sysconfig.OpenSSLConfig) []fileSettings {
	files := []fileSettings{}
	for _, setting := range config.Defaults {
		i := slices.IndexFunc(files, func(f fileSettings) bool { return f.path == setting.File })
		if i < 0 {
			i = len(files)
			files = append(files, fileSettings{path: setting.File})
		}
		files[i].settings = append(files[i].settings, setting.Text)
	}
	return files
}

// place remembers a name inside an image, once.
func (r *imageReader) place(name string) {
	if !slices.Contains(r.places, name) {
		r.places = append(r.places, name)
	}
}

// addOwnConfigs adds the openssl.cnf that the programs of a running container read,
// unless it is an image's file, which is in the report by then. A program that was
// started with OPENSSL_CONF, or Node.js's option, does not read it, nor does it
// matter to one that has only OpenSSL's cryptography loaded and not its TLS.
func addOwnConfigs(report *hostreport.Report, container subject.StartedContainer) {
	folders := map[string]string{} // by the library's path in the container
	type named struct {
		name     string // of the openssl.cnf
		includes sysconfig.IncludesFrom
	}
	users := map[named][]string{}
	relative := relativeReader{root: container.Root, known: map[string]bool{}}
	for _, process := range container.Result.Processes {
		used := processreport.Program{Files: process.Files}
		if process.Settings[opensslsettings.ConfigVariable] != "" || process.Settings[nodeOption] != "" || !used.Uses("libssl") {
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
			if folder == "" {
				continue
			}
			own := named{name: path.Join(folder, configName)}
			if relative.in(own.name) {
				own.includes = includesFrom(process)
			}
			if !slices.Contains(users[own], process.Called()) {
				users[own] = append(users[own], process.Called())
			}
		}
	}
	files := []named{}
	for own := range users {
		files = append(files, own)
	}
	slices.SortFunc(files, func(a, b named) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.includes.Variable, b.includes.Variable))
	})
	for _, own := range files {
		view := containers.Rooted(container.Root)
		config, err := sysconfig.ReadOpenSSLConfigIn(view, own.name, own.includes)
		if err != nil || config == nil {
			continue
		}
		sort.Strings(users[own])
		addProblems(report, container.Name, config.Unread)
		for _, file := range byFile(config) {
			addOwnConfig(report, container, view, file, users[own])
		}
	}
}

// addOwnConfig adds one file of those that addOwnConfigs found.
func addOwnConfig(report *hostreport.Report, container subject.StartedContainer, view *containers.View, file fileSettings, programs []string) {
	inside, _ := view.Leads(file.path) // as whereIs has it
	if slices.ContainsFunc(report.ContainerOpenSSLConfigs, func(c opensslreport.ContainerConfig) bool {
		return c.Container == "" && container.Is(inside, c.Path)
	}) {
		return
	}
	// One mounted into it is in the report by now, without its programs.
	if i := slices.IndexFunc(report.ContainerOpenSSLConfigs, func(c opensslreport.ContainerConfig) bool {
		return c.Container == container.Name && c.Path == inside
	}); i >= 0 {
		report.ContainerOpenSSLConfigs[i].Programs = programs
		return
	}
	report.ContainerOpenSSLConfigs = append(report.ContainerOpenSSLConfigs, opensslreport.ContainerConfig{
		Path: inside, Container: container.Name, Programs: programs, DefaultSettings: file.settings})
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
