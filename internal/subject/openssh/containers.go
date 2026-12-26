package openssh

// OpenSSH in images and containers: the sshd and ssh programs that the disk search
// finds there, judged by their version and by what KexAlgorithms is set to beside
// them. The ciphers and MACs that are set there are judged too, as findings: they do not
// matter for the readiness. Reading them is in package scan/host/collectors/openssh.
//
// One program file can be in several images, made from one another, whose settings
// differ. Each image has its own answer then (PQPart.InImages), and the program's is
// the worst of them.

import (
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// ContainersName is the finder's name.
const ContainersName = "openssh-in-containers"

// ContainerFinder is OpenSSH in images and containers as a finder. It holds nothing.
type ContainerFinder struct{}

var (
	_ subject.Finder    = ContainerFinder{}
	_ subject.Sectioned = ContainerFinder{}
	_ subject.Stacked   = ContainerFinder{}
	_ subject.Tabled    = ContainerFinder{}
	_ subject.Referring = ContainerFinder{}
)

func (ContainerFinder) Name() string { return ContainersName }

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (ContainerFinder) Section() subject.Section { return subject.SectionSSH }

func (ContainerFinder) Present(report *hostreport.Report) bool { return len(report.ContainerSSH) > 0 }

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
	judgeSymmetricInContainers(report, c, f)
}

// symmetricSetting is a setting of Ciphers and MACs, and the images and containers with it.
type symmetricSetting struct {
	server                    bool
	ciphers, macs, unreadable string
	names                     []string
}

// judgeSymmetricInContainers notes the ciphers and MACs set in images and containers, as
// judgeSymmetric does those of the machine. Images of one distribution are mostly set up
// alike, so those with the same settings share a finding that names them.
func judgeSymmetricInContainers(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	settings := []*symmetricSetting{}
	for _, program := range report.ContainerSSH {
		for _, s := range program.Settings {
			if s.CiphersSetting == "" && s.MACsSetting == "" {
				continue
			}
			at := slices.IndexFunc(settings, func(known *symmetricSetting) bool {
				return known.server == program.Server && known.ciphers == s.CiphersSetting && known.macs == s.MACsSetting && known.unreadable == s.NotRead
			})
			if at < 0 {
				at = len(settings)
				settings = append(settings, &symmetricSetting{server: program.Server, ciphers: s.CiphersSetting, macs: s.MACsSetting, unreadable: s.NotRead})
			}
			if name := whereSet(report, program, s); !slices.Contains(settings[at].names, name) {
				settings[at].names = append(settings[at].names, name)
			}
		}
	}
	for _, s := range settings {
		name := "OpenSSH client in "
		if s.server {
			name = "OpenSSH server in "
		}
		name += containerpaths.ListNames(s.names)
		macs := opensshreport.ListedNames(s.macs, sshreport.MACPrimitives)
		use := cipherUse(c, s.macs, s.unreadable, macs)
		for _, a := range opensshreport.ListedNames(s.ciphers, sshreport.CipherPrimitives) {
			f.NoteAbout(name, "allows cipher "+a.Name, c.ClassifyAs(subject.ProtocolSSH, use, a.Name, a.Primitives))
		}
		for _, a := range macs {
			f.NoteAbout(name, "allows MAC "+a.Name, c.ClassifyAs(subject.ProtocolSSH, "", a.Name, a.Primitives))
		}
	}
}

// whereSet names the container or the image that a setting is of, or gives the program's
// path if the image has no name.
func whereSet(report *hostreport.Report, program opensshreport.InContainers, setting opensshreport.ContainerSetting) string {
	if program.Container != "" {
		return program.Container
	}
	if report.ReadinessFacts != nil {
		for _, image := range report.ReadinessFacts.Images {
			if image.Name != "" && slices.Equal(image.Layers, setting.Layers) {
				return image.Name
			}
		}
	}
	return program.Path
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
			for _, property := range settingProperties(setting, name) {
				if !slices.Contains(properties, property) {
					properties = append(properties, property)
				}
			}
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: refStart + program.Container + program.Path + "@" + program.Version, Name: name, Version: program.Version, Properties: properties})
	}
}

// settingProperties are the settings for the CBOM. Ciphers and MACs are there only if they
// are set.
func settingProperties(setting opensshreport.ContainerSetting, program string) []subject.Property {
	kex := setting.KexSetting + " (set in " + setting.KexSetIn + ")"
	switch {
	case setting.NotRead != "":
		kex = "not known: " + setting.NotRead
	case setting.KexSetting == "":
		kex = "not set (" + program + "'s default)"
	}
	properties := []subject.Property{{Name: "clavesight:ssh-kex-algorithms", Value: kex}}
	if setting.CiphersSetting != "" {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-ciphers", Value: setting.CiphersSetting + " (set in " + setting.CiphersSetIn + ")"})
	}
	if setting.MACsSetting != "" {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-macs", Value: setting.MACsSetting + " (set in " + setting.MACsSetIn + ")"})
	}
	return properties
}
