package openssh

// Reading OpenSSH in images and containers: the sshd and ssh programs that the disk
// search finds there, and what KexAlgorithms, Ciphers and MACs are set to beside them. In
// images of the Red Hat family that is the image's own crypto policy, which its sshd_config and
// ssh_config include.
//
// One program file can be in several images, made from one another, whose settings
// differ, and each has its own entry in the program's settings.
//
// A container that has set a program up differently from its image has an entry of its
// own, whether or not it runs. A running one is read as it is there, which also shows
// what is mounted over its files.

import (
	"io/fs"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

// Containers finds the OpenSSH programs of images and containers. It holds nothing.
type Containers struct{}

var (
	_ subject.Recogniser = Containers{}
	_ subject.Filed      = Containers{}
	_ subject.Started    = Containers{}
)

// programFolders are where OpenSSH's programs are. A copy anywhere else has settings
// in a place that is not known.
var programFolders = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

// Wants says whether a file is called sshd or ssh and is where a container has them.
func (Containers) Wants(file string, entry fs.DirEntry) bool {
	if name := entry.Name(); name != "sshd" && name != "ssh" || !entry.Type().IsRegular() {
		return false
	}
	top := containerpaths.Top(file)
	return top != "" && slices.Contains(programFolders, path.Dir(strings.TrimPrefix(filepath.ToSlash(file), top)))
}

// Recognise adds the program to the report. Its settings are read later, when the
// images are known (MarkStarted). The file is not taken, as it can have a library
// built in.
func (Containers) Recognise(report *hostreport.Report, file, full string, _ subject.Found) bool {
	if version, _, _ := sysconfig.SSHDVersionAt(full); version != "" {
		report.ContainerSSH = append(report.ContainerSSH, opensshreport.InContainers{
			Path: file, Server: path.Base(file) == "sshd", Version: version, Settings: []opensshreport.ContainerSetting{}})
	}
	return false
}

// Files are the programs in images.
func (Containers) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, p := range report.ContainerSSH {
		if p.Container == "" {
			paths = append(paths, p.Path)
		}
	}
	return paths
}

// StartSettings asks for none: MarkStarted is for the running containers.
func (Containers) StartSettings() []processreport.StartSetting { return nil }

// MarkStarted reads the settings in each image that has one of the programs, and then
// those of the running containers.
func (Containers) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
	if started.System == "windows" {
		return nil
	}
	changed := readImages(report, "/")
	for _, container := range started.Containers {
		addRunningServer(report, container, changed)
	}
	return nil
}

// The reasons why settings are not known.
const (
	ownFilesUnread = "it is in a container's own files, and its settings may be in the container's image, which is not known"
	layerUnread    = "it is in a layer of an image that is not known, and its settings may be in another layer"
)

// readImages reads the settings in each image that has one of the programs. root is
// "/" except in tests. A program that no image shows, as the layers above replaced or
// deleted it, is taken out of the report.
//
// It returns the entries of the containers that have set up their image's sshd
// themselves: the place in report.ContainerSSH, by the folder of their own files.
func readImages(report *hostreport.Report, root string) (changed map[string]int) {
	changed = map[string]int{}
	paths := Containers{}.Files(report)
	if len(paths) == 0 {
		return changed
	}
	images := containers.Read(root).ImagesWith(paths)
	kept := []opensshreport.InContainers{}
	for _, program := range report.ContainerSSH {
		top := containerpaths.Top(program.Path)
		for _, image := range images {
			if !slices.Contains(image.Layers, top) {
				continue
			}
			view := image.View(root)
			inside := strings.TrimPrefix(program.Path, top)
			if !shows(view, root, program.Path) {
				continue
			}
			setting := opensshreport.ContainerSetting{Layers: image.Layers}
			switch {
			case image.Container && len(image.Below) == 0:
				setting.NotRead = ownFilesUnread
			case image.Name == "" && containerpaths.IsLayer(top):
				setting.NotRead = layerUnread
			default:
				setting = readSetting(view, inside, program.Server)
				setting.Layers = image.Layers
			}
			program.Settings = append(program.Settings, setting)
		}
		if len(program.Settings) > 0 {
			kept = append(kept, program)
		}
	}
	report.ContainerSSH = kept
	for _, program := range kept {
		for _, image := range images {
			if !image.Container || !slices.Contains(image.Below, containerpaths.Top(program.Path)) || !shows(image.View(root), root, program.Path) {
				continue
			}
			inside := strings.TrimPrefix(program.Path, containerpaths.Top(program.Path))
			here := readSetting(image.View(root), inside, program.Server)
			if reflect.DeepEqual(here, readSetting(containers.Image{Layers: image.Below}.View(root), inside, program.Server)) {
				continue // as its image has it
			}
			if program.Server {
				changed[image.Layers[0]] = len(report.ContainerSSH)
			}
			report.ContainerSSH = append(report.ContainerSSH, opensshreport.InContainers{Path: inside, Server: program.Server, Version: program.Version,
				Container: image.ContainerName(), Settings: []opensshreport.ContainerSetting{here}})
		}
	}
	return changed
}

// shows says whether a view has the program at this path of the machine, and not
// another in its place.
func shows(view *containers.View, root, program string) bool {
	place := view.Locate(strings.TrimPrefix(program, containerpaths.Top(program)))
	return filepath.ToSlash(place) == filepath.ToSlash(filepath.Join(root, program))
}

// readSetting reads what is set for a program's algorithms. program is its path in the
// container.
func readSetting(view *containers.View, program string, server bool) opensshreport.ContainerSetting {
	if server {
		return readServerSetting(view, program, usualFile(view, program, "sshd_config"), nil)
	}
	config := sysconfig.ReadSSHClientConfigIn(view, usualFile(view, program, "ssh_config"))
	if config == nil {
		return opensshreport.ContainerSetting{Layers: []string{}}
	}
	return opensshreport.ContainerSetting{Layers: []string{}, KexSetting: config.KexAlgorithms, KexSetIn: config.KexFile,
		CiphersSetting: config.Ciphers, CiphersSetIn: config.CiphersFile, MACsSetting: config.MACs, MACsSetIn: config.MACsFile,
		NotRead: couldNotRead(config.Unreadable)}
}

// usualFile gives the settings file that a program of a container reads if it is not told
// of another.
func usualFile(view *containers.View, program, name string) string {
	folder, vendor := sshFolder(program), ""
	if folder == "/etc/ssh" {
		vendor = vendorFolder + "/" + name
	}
	return settingsFile(folder+"/"+name, vendor, program, view.Locate)
}

// readServerSetting is readSetting for an sshd that reads this settings file, and was given
// these lines on its command line.
func readServerSetting(view *containers.View, program, file string, given []string) opensshreport.ContainerSetting {
	config := sysconfig.ReadSSHDConfigIn(view, file, sshFolder(program), given)
	if config == nil {
		return opensshreport.ContainerSetting{Layers: []string{}}
	}
	return opensshreport.ContainerSetting{Layers: []string{}, KexSetting: config.KexAlgorithms, KexSetIn: config.KexFile,
		CiphersSetting: config.Ciphers, CiphersSetIn: config.CiphersFile, MACsSetting: config.MACs, MACsSetIn: config.MACsFile,
		NotRead: couldNotRead(config.Unreadable)}
}

// couldNotRead is why settings are not known, for a file that could not be read, "" for none.
func couldNotRead(file string) string {
	if file == "" {
		return ""
	}
	return "could not read " + file
}

// addRunningServer reads the settings of an sshd that runs in a container, and adds
// it if they are not those of its image. (An ssh runs for as long as a connection
// lasts, so what is running says little of the client.) changed is from readImages:
// where the container's settings are there already, those it runs with take their
// place, as something may be mounted over its files.
func addRunningServer(report *hostreport.Report, container subject.StartedContainer, changed map[string]int) {
	i := slices.IndexFunc(container.Result.Processes, func(p processreport.Process) bool { return path.Base(p.Program) == "sshd" })
	if i < 0 {
		return
	}
	program := container.Result.Processes[i].Program
	view := containers.Rooted(container.Root)
	setting := readSetting(view, program, true)
	for _, start := range serviceconf.NamedIn(container.Result.Processes)[serviceconf.OpenSSH] {
		file := usualFile(view, start.Program, "sshd_config")
		if len(start.Files) > 0 {
			file = start.Files[0] // told of it with -f
		}
		if _, err := regularfile.Stat(view.Locate(file)); err == nil {
			setting = readServerSetting(view, start.Program, file, givenLines(start))
			break
		}
	}
	if i, found := changed[container.Layer]; found {
		report.ContainerSSH[i].Settings = []opensshreport.ContainerSetting{setting}
		return
	}

	for k := range report.ContainerSSH {
		known := &report.ContainerSSH[k]
		if known.Container == container.Name && known.Server && reflect.DeepEqual(known.Settings, []opensshreport.ContainerSetting{setting}) {
			return // for a container whose own folder is not known
		}
		if known.Container != "" || !container.Is(program, known.Path) {
			continue
		}
		own := container.Layer != "" && containerpaths.Top(known.Path) == container.Layer
		for j := range known.Settings {
			of := &known.Settings[j]
			if own || of.NotRead == ownFilesUnread || of.NotRead == layerUnread { // here is the whole of it
				layers := of.Layers
				*of = setting
				of.Layers = layers
				return
			}
			if sameSettings(container, *of, setting) {
				return
			}
		}
	}
	version, _, _ := sysconfig.SSHDVersionAt(view.Locate(program))
	if version == "" {
		return // not OpenSSH's
	}
	report.ContainerSSH = append(report.ContainerSSH, opensshreport.InContainers{Path: program, Server: true, Version: version,
		Container: container.Name, Settings: []opensshreport.ContainerSetting{setting}})
}

// sameSettings says whether what a running container has set is what an image has, from
// the same files.
func sameSettings(container subject.StartedContainer, inImage, inContainer opensshreport.ContainerSetting) bool {
	return inImage.KexSetting == inContainer.KexSetting && inImage.CiphersSetting == inContainer.CiphersSetting &&
		inImage.MACsSetting == inContainer.MACsSetting && inImage.NotRead == inContainer.NotRead &&
		sameFile(container, inImage.Layers, inImage.KexSetIn, inContainer.KexSetIn) &&
		sameFile(container, inImage.Layers, inImage.CiphersSetIn, inContainer.CiphersSetIn) &&
		sameFile(container, inImage.Layers, inImage.MACsSetIn, inContainer.MACsSetIn)
}

// sameFile says whether the file that sets something in a running container is the
// one that does in an image: another image can have the same setting, and that does
// not make it the container's own image. With no setting in either there is no file
// to compare, and the two are taken to be the same.
func sameFile(container subject.StartedContainer, layers []string, inImage, inContainer string) bool {
	if inImage != inContainer || inImage == "" {
		return inImage == inContainer
	}
	return container.Is(inContainer, containers.Image{Layers: layers}.View("/").Place(inImage))
}
