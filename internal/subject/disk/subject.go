// Package disk is the disk encryption subject (see package subject): the
// encrypted volumes of the machine (LUKS on Linux, BitLocker on Windows, GELI on FreeBSD, ZFS),
// their data cipher, and whether any can be unlocked with public-key
// cryptography, which a quantum computer could break.
//
// This package works only from the report, so a saved one is judged in the same
// way: the verdicts, the DISK ENCRYPTION section of the report and its CBOM
// components (this file), and the readiness answer, "data at rest" (parts.go).
// Reading the volumes is in scan/host/collectors/disk.
package disk

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "disk"

// readinessProtocol is what the machine's summary calls these parts, and
// the name its "data at rest" answer is set under.
const readinessProtocol = hostreport.AnswerDisk

// Subject is the disk encryption as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Placed  = Subject{}
	_ subject.Pathed  = Subject{}
	_ subject.Showing = Subject{}
)

// Early puts the section before the package list, where the report has
// always had it (see subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceEarly }

func (Subject) Name() string { return Name }

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	if report.DiskEncryption != nil {
		for _, v := range report.DiskEncryption.Volumes {
			paths = append(paths, v.Device)
		}
	}
	return paths
}

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Disk encryption: ", "Disk unlock: "}}
}

// ReadinessAnswer describes the answer the parts below make up.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: readinessProtocol, Label: "Data at rest"}
}

func (Subject) Present(report *hostreport.Report) bool { return report.DiskEncryption != nil }

// Readiness gives a part for each volume, and one for what could not be
// looked at.
func (Subject) Readiness(report *hostreport.Report) []hostreport.PQPart {
	return diskParts(report.DiskEncryption)
}

// Judge classifies each volume's data cipher, and the public-key algorithm
// of each way to unlock it.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.DiskEncryption.Volumes {
		v := &report.DiskEncryption.Volumes[i]
		if len(v.Primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, v.Algorithm, v.Primitives)
			f.Judge(diskreport.PartDiskVolume, v.Device, verdict)
			f.Note("Disk encryption", v.Algorithm+" ("+v.Device+")", verdict)
		}
		for k := range v.Unlock {
			method := &v.Unlock[k]
			if len(method.Primitives) == 0 {
				continue
			}
			verdict := c.ClassifyAs(subject.ProtocolHost, subject.UseKeyExchange, method.Type, method.Primitives)
			f.Judge(diskreport.PartDiskUnlock, diskreport.UnlockItem(v.Device, method.Type), verdict)
			f.Note("Disk unlock", method.Type+" ("+v.Device+")", verdict)
		}
	}
}

// Draw lists the encrypted volumes and what unlocks each.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d subject.Drawing) {
	disks := report.DiskEncryption
	d.Heading("DISK ENCRYPTION")
	d.Explain("This section lists the encrypted disks, and says whether the way each is unlocked would stand up to a quantum computer.")
	rows := [][]string{}
	if r != nil && r.Answer(readinessProtocol) != "" {
		rows = append(rows, []string{"Post-quantum (disk unlock):", d.AnswerText(r.Answer(readinessProtocol))})
	}
	if disks.NotChecked != "" {
		d.Table(2, append(rows, []string{"Not checked:", disks.NotChecked}))
		return
	}
	// How many encrypted disks there are, and how many could not be read
	// to tell, in one line: "(none found)" on its own read as if the
	// section had nothing to say.
	found := fmt.Sprintf("%d", len(disks.Volumes))
	if len(disks.Volumes) == 0 {
		found = "none found"
	}
	if disks.DisksNotReadable == 1 {
		found += ", but 1 disk could not be read (run as root to look at it)"
	} else if disks.DisksNotReadable > 1 {
		found += fmt.Sprintf(", but %d disks could not be read (run as root to look at them)", disks.DisksNotReadable)
	}
	d.Table(2, append(rows, []string{"Encrypted disks:", found}))
	for _, volume := range disks.Volumes {
		name := volume.Device + " (" + volume.Format
		switch volume.MappedAs {
		case "":
		case volume.Device:
			name += ", open"
		default:
			name += ", open as " + volume.MappedAs
		}
		d.Subheading(name + ")")
		rows := [][]string{}
		if volume.Unprotected {
			rows = append(rows, []string{"Protection:", "OFF: the key is stored on the disk"})
		}
		if volume.Unread != "" {
			rows = append(rows, []string{"Not read:", volume.Unread})
			d.Table(4, rows)
			continue
		}
		rows = append(rows, []string{"Cipher:", fmt.Sprintf("%s (%s, %d-bit key)", volume.Algorithm, volume.Cipher, volume.KeyBits) +
			d.VerdictSuffix(v.Of(diskreport.PartDiskVolume, volume.Device))})
		if volume.HeaderFile != "" {
			rows = append(rows, []string{"Header:", volume.HeaderFile})
		}
		if len(volume.SameKey) > 0 {
			rows = append(rows, []string{"Same key:", firstFew(volume.SameKey)})
		}
		d.Table(4, rows)
		d.Label(4, "Unlocked by:")
		unlock := [][]string{{"METHOD", "PUBLIC-KEY?", d.VerdictColumn(), "DETAIL"}}
		for _, m := range volume.Unlock {
			// Only a public-key method is judged (a passphrase is not).
			verdict := ""
			if judged := v.Of(diskreport.PartDiskUnlock, diskreport.UnlockItem(volume.Device, m.Type)); judged.Classification != "" {
				verdict = d.VerdictCell(judged)
			}
			unlock = append(unlock, []string{m.Type, m.PublicKey.YesNo(), verdict, m.Detail})
		}
		d.HeadedTable(6, unlock)
	}
}

// firstFew names the first datasets of a list, which can have hundreds.
func firstFew(names []string) string {
	const most = 5
	if len(names) <= most+1 {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", len(names)-most)
}

// AddToCBOM adds each encrypted volume as a protocol of type "other",
// pointing at its data cipher; how it is unlocked is kept in properties.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, v := range report.DiskEncryption.Volumes {
		properties := []subject.Property{}
		for _, m := range v.Unlock {
			text := m.Type + ": public-key " + m.PublicKey.YesNo()
			if m.Detail != "" {
				text += " (" + m.Detail + ")"
			}
			properties = append(properties, subject.Property{Name: "clavesight:disk-unlock", Value: text})
		}
		if len(v.SameKey) > 0 {
			properties = append(properties, subject.Property{Name: "clavesight:note", Value: "the same key encrypts: " + strings.Join(v.SameKey, ", ")})
		}
		if v.HeaderFile != "" {
			properties = append(properties, subject.Property{Name: "clavesight:note", Value: "its header is in " + v.HeaderFile})
		}
		if v.Unprotected {
			properties = append(properties, subject.Property{Name: "clavesight:note", Value: "protection is off: the key is stored on the disk"})
		}
		if v.Unread != "" {
			properties = append(properties, subject.Property{Name: "clavesight:note", Value: v.Unread})
		}
		component := subject.ProtocolComponent{
			Ref:        "protocol:disk:" + v.Device,
			Name:       v.Format + " encrypted volume " + v.Device,
			Kind:       "other",
			Properties: properties,
		}
		if v.Algorithm != "" {
			component.Assets = []subject.Asset{subject.Algorithm{Name: v.Algorithm, Role: subject.Encryption, Primitives: v.Primitives}}
		}
		b.AddProtocol(component)
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionDiskBoot }
