package openssh

// OpenSSH in images and containers: the sshd and ssh programs that the disk search
// finds there, judged by their version and by what KexAlgorithms is set to beside
// them. In images of the Red Hat family that is the image's own crypto policy, which
// its sshd_config and ssh_config include.
//
// One program file can be in several images, made from one another, whose settings
// differ. Each image has its own answer then (PQPart.InImages), and the program's is
// the worst of them.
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
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

// ContainerFinder is OpenSSH in images and containers as a finder. It holds nothing.
type ContainerFinder struct{}

var (
	_ subject.Finder    = ContainerFinder{}
	_ subject.Sectioned = ContainerFinder{}
	_ subject.Stacked   = ContainerFinder{}
	_ subject.Tabled    = ContainerFinder{}
	_ subject.Referring = ContainerFinder{}
	_ subject.Started   = ContainerFinder{}
)

func (ContainerFinder) Name() string { return "openssh-in-containers" }

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (ContainerFinder) Section() subject.Section { return subject.SectionSSH }

func (ContainerFinder) Present(report *hostreport.Report) bool { return len(report.ContainerSSH) > 0 }

// programFolders are where OpenSSH's programs are. A copy anywhere else has settings
// in a place that is not known.
var programFolders = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

// Wants says whether a file is called sshd or ssh and is where a container has them.
func (ContainerFinder) Wants(file string, entry fs.DirEntry) bool {
	if name := entry.Name(); name != "sshd" && name != "ssh" || !entry.Type().IsRegular() {
		return false
	}
	top := containers.Top(file)
	return top != "" && slices.Contains(programFolders, path.Dir(strings.TrimPrefix(filepath.ToSlash(file), top)))
}

// Recognise adds the program to the report. Its settings are read later, when the
// images are known (MarkStarted). The file is not taken, as it can have a library
// built in.
func (ContainerFinder) Recognise(report *hostreport.Report, file, full string, _ subject.Found) bool {
	if version, _, _ := sysconfig.SSHDVersionAt(full); version != "" {
		report.ContainerSSH = append(report.ContainerSSH, opensshreport.InContainers{
			Path: file, Server: path.Base(file) == "sshd", Version: version, Settings: []opensshreport.ContainerSetting{}})
	}
	return false
}

// Files are the programs in images.
func (ContainerFinder) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, p := range report.ContainerSSH {
		if p.Container == "" {
			paths = append(paths, p.Path)
		}
	}
	return paths
}

// StartSettings asks for none: MarkStarted is for the running containers.
func (ContainerFinder) StartSettings() []processreport.StartSetting { return nil }

// MarkStarted reads the settings in each image that has one of the programs, and then
// those of the running containers.
func (ContainerFinder) MarkStarted(report *hostreport.Report, started subject.StartedPrograms) []string {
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
	paths := ContainerFinder{}.Files(report)
	if len(paths) == 0 {
		return changed
	}
	images := containers.Read(root).ImagesWith(paths)
	kept := []opensshreport.InContainers{}
	for _, program := range report.ContainerSSH {
		top := containers.Top(program.Path)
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
			case image.Name == "" && containers.IsLayer(top):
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
			if !image.Container || !slices.Contains(image.Below, containers.Top(program.Path)) || !shows(image.View(root), root, program.Path) {
				continue
			}
			inside := strings.TrimPrefix(program.Path, containers.Top(program.Path))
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
	place := view.Locate(strings.TrimPrefix(program, containers.Top(program)))
	return filepath.ToSlash(place) == filepath.ToSlash(filepath.Join(root, program))
}

// readSetting reads what is set for a program's key exchange. program is its path in
// the container.
func readSetting(view *containers.View, program string, server bool) opensshreport.ContainerSetting {
	folder := "/etc/ssh"
	if strings.HasPrefix(program, "/usr/local/") {
		folder = "/usr/local/etc/ssh"
	}
	setting := opensshreport.ContainerSetting{Layers: []string{}}
	unreadable := ""
	if server {
		if config := sysconfig.ReadSSHDConfigIn(view, folder+"/sshd_config"); config != nil {
			setting.KexSetting, setting.KexSetIn, unreadable = config.KexAlgorithms, config.KexFile, config.Unreadable
		}
	} else if config := sysconfig.ReadSSHClientConfigIn(view, folder+"/ssh_config"); config != nil {
		setting.KexSetting, setting.KexSetIn, unreadable = config.KexAlgorithms, config.KexFile, config.Unreadable
	}
	if unreadable != "" {
		setting.NotRead = "could not read " + unreadable
	}
	return setting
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
		own := container.Layer != "" && containers.Top(known.Path) == container.Layer
		for j := range known.Settings {
			of := &known.Settings[j]
			if own || of.NotRead == ownFilesUnread || of.NotRead == layerUnread { // here is the whole of it
				of.KexSetting, of.KexSetIn, of.NotRead = setting.KexSetting, setting.KexSetIn, setting.NotRead
				return
			}
			if of.KexSetting == setting.KexSetting && of.NotRead == setting.NotRead && sameFile(container, of.Layers, of.KexSetIn, setting.KexSetIn) {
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

// sameFile says whether the file that sets a running container's key exchange is the
// one that does in an image: another image can have the same setting, and that does
// not make it the container's own image. With no setting in either there is no file
// to compare, and the two are taken to be the same.
func sameFile(container subject.StartedContainer, layers []string, inImage, inContainer string) bool {
	if inImage != inContainer || inImage == "" {
		return inImage == inContainer
	}
	return container.Is(inContainer, containers.Image{Layers: layers}.View("/").Place(inImage))
}

// containerAnswer judges a program with one of its settings.
func containerAnswer(program opensshreport.InContainers, setting opensshreport.ContainerSetting) hostreport.AnswerInImage {
	answer := hostreport.AnswerInImage{Layers: setting.Layers}
	if setting.NotRead != "" {
		answer.PostQuantum, answer.Why = hostreport.ReadyUnknown, "its settings are not known: "+setting.NotRead
		return answer
	}
	answer.PostQuantum, answer.Why, answer.RestsOn = kexAnswer(setting.KexSetting, program.Version)
	if !program.Server {
		answer.Why = strings.ReplaceAll(answer.Why, "sshd's", "ssh's")
	}
	if setting.KexSetIn != "" {
		answer.Why += " (set in " + setting.KexSetIn + ")"
	}
	return answer
}

// containerPart gives the readiness of one program.
func containerPart(program opensshreport.InContainers) hostreport.PQPart {
	name := "OpenSSH client"
	if program.Server {
		name = "OpenSSH server"
	}
	part := hostreport.PQPart{Protocol: hostreport.AnswerSSH, Kind: hostreport.KindProgram, Name: name, Version: program.Version,
		What: softwarereport.VersionText(name, program.Version), Path: program.Path, Item: program.Container}
	if program.Container != "" {
		part.What += " in " + program.Container
	}
	if len(program.Settings) == 0 { // not in a report that this version saved
		part.NotKnown("its settings were not read")
		return part
	}

	// The worst answer is the program's.
	order := []string{hostreport.ReadyNo, hostreport.ReadyUnknown, hostreport.ReadyYes}
	answers := []hostreport.AnswerInImage{}
	for _, setting := range program.Settings {
		answers = append(answers, containerAnswer(program, setting))
	}
	worst := slices.MinFunc(answers, func(a, b hostreport.AnswerInImage) int {
		return slices.Index(order, a.PostQuantum) - slices.Index(order, b.PostQuantum)
	})
	part.PostQuantum, part.Why, part.RestsOn = worst.PostQuantum, worst.Why, worst.RestsOn
	same := 0
	for _, answer := range answers {
		if answer.PostQuantum == worst.PostQuantum {
			same++
		}
	}
	if same < len(answers) {
		part.Why = "in " + strconv.Itoa(same) + " of the " + strconv.Itoa(len(answers)) + " images that have it, " + part.Why
	}
	part.InImages = answers
	return part
}

// Stacks gives a part for each program.
func (ContainerFinder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, program := range report.ContainerSSH {
		part := subject.StackPart{PQPart: containerPart(program)}
		if program.Container == "" { // else the path is the container's, not this machine's
			part.File = program.Path
		}
		parts = append(parts, part)
	}
	return parts
}

// Judge classifies each program by what its readiness part found, as the machine's
// own server and client are.
func (ContainerFinder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, program := range report.ContainerSSH {
		name, pq, noPQ := "OpenSSH client", catalogue.SSHClientPQ, catalogue.SSHClientNoPQ
		if program.Server {
			name, pq, noPQ = "OpenSSH server", catalogue.SSHServerPQ, catalogue.SSHServerNoPQ
		}
		if primitives := primitivesOfItem(report, program.Path, program.Container, pq, noPQ); len(primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, name, primitives)
			f.Judge(opensshreport.PartOpenSSHInContainers, opensshreport.ContainersItem(program), verdict)
			f.NoteItem(opensshreport.ContainersItem(program), verdict)
		}
	}
}

// Rows gives the COMPLIANCE cell of each program's row in the software table.
func (ContainerFinder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	rows := subject.TableRows{RowCompliance: map[string]string{}}
	for _, program := range report.ContainerSSH {
		item := opensshreport.ContainersItem(program)
		rows.Findings = append(rows.Findings, item)
		if cell := d.PolicyColumn(v.Of(opensshreport.PartOpenSSHInContainers, item), nil); cell != "" {
			part := containerPart(program)
			rows.RowCompliance[subject.RowKey(part.Title(), part.Path, part.Item)] = cell
		}
	}
	return rows
}

// refStart starts the programs' references in the CBOM.
const refStart = "openssh:"

// MachineRefs says a machine depends on these components (subject.Referring).
func (ContainerFinder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: refStart}}
}

// AddToCBOM adds a component of type "application" for each program, with each
// different setting it has.
func (ContainerFinder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, program := range report.ContainerSSH {
		name := "ssh"
		if program.Server {
			name = "sshd"
		}
		properties := []subject.Property{{Name: "clavesight:path", Value: program.Path}}
		if program.Container != "" {
			properties = append(properties, subject.Property{Name: "clavesight:running-in", Value: program.Container})
		}
		for _, setting := range program.Settings {
			property := subject.Property{Name: "clavesight:ssh-kex-algorithms", Value: settingText(setting, name)}
			if !slices.Contains(properties, property) {
				properties = append(properties, property)
			}
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: refStart + program.Container + program.Path + "@" + program.Version, Name: name, Version: program.Version, Properties: properties})
	}
}

// settingText is a setting for the CBOM.
func settingText(setting opensshreport.ContainerSetting, program string) string {
	switch {
	case setting.NotRead != "":
		return "not known: " + setting.NotRead
	case setting.KexSetting == "":
		return "not set (" + program + "'s default)"
	}
	return setting.KexSetting + " (set in " + setting.KexSetIn + ")"
}
