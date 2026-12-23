package disk

// This file reports encrypted volumes (diskcrypt/: LUKS on Linux,
// BitLocker on Windows) and answers "data at rest": is any volume unlocked by a method that
// uses public-key cryptography, which a quantum computer could break?
//
// It is answered separately from TLS and SSH, and does not affect them.

import (
	"errors"
	"runtime"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject/disk/diskcrypt"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// collectDiskEncryption lists the encrypted volumes of a Linux or Windows
// machine. It looks only at the real machine (root "/" on Linux, "" on
// Windows), never at the sample files of a test.
func collectDiskEncryption(report *hostreport.Report, root string) {
	if !(runtime.GOOS == "linux" && root == "/") && !(runtime.GOOS == "windows" && root == "") {
		return
	}
	var result diskcrypt.Result
	var err error
	if runtime.GOOS == "windows" {
		result, err = diskcrypt.ReadBitLocker()
	} else {
		result, err = diskcrypt.Read(root)
	}
	record(report, result, err)
}

// record puts what was read in the report. It is apart from
// collectDiskEncryption so that a test needs no encrypted disk.
func record(report *hostreport.Report, result diskcrypt.Result, err error) {
	report.DiskEncryption = &diskreport.Encryption{Volumes: []diskreport.Volume{}, DisksNotReadable: result.Unreadable}
	if err != nil {
		report.DiskEncryption.NotChecked = err.Error()
		if !errors.Is(err, diskcrypt.ErrNeedsAdministrator) {
			report.Problems = append(report.Problems, "could not look for encrypted volumes: "+err.Error())
		}
		return
	}
	for _, found := range result.Volumes {
		volume := diskreport.Volume{Device: found.Device, MappedAs: found.MappedAs, Format: found.Format,
			Cipher: found.Cipher, KeyBits: scalar.Bits(found.KeyBits), Unprotected: found.Unprotected, Unread: found.Unread, Unlock: []diskreport.UnlockMethod{}}
		volume.Algorithm, volume.Primitives = diskcrypt.CipherName(found.Cipher, found.KeyBits)
		for _, m := range found.Unlock {
			method := diskreport.UnlockMethod{Type: m.Type, Detail: m.Detail, PublicKey: scalar.No}
			switch {
			case m.Unknown:
				method.PublicKey = scalar.Unknown
			case m.PublicKey:
				method.PublicKey = scalar.Yes
			}
			// Only names the policy knows; a volume's header is not trusted.
			switch m.Primitive {
			case "P-256", "P-384", "P-521", "RSA-2048":
				method.Primitives = []string{m.Primitive}
			}
			volume.Unlock = append(volume.Unlock, method)
		}
		report.DiskEncryption.Volumes = append(report.DiskEncryption.Volumes, volume)
	}
}

// addNew adds a text to a list that does not have it yet: a volume can have two
// unlock methods of one kind (two Tang servers).
func addNew(list []string, text string) []string {
	if slices.Contains(list, text) {
		return list
	}
	return append(list, text)
}

// diskParts are the "data at rest" parts of the readiness summary.
func diskParts(d *diskreport.Encryption) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, v := range d.Volumes {
		part := hostreport.PQPart{Protocol: hostreport.AnswerDisk, Name: v.Format, What: v.Format + " volume", Path: v.Device, PostQuantum: hostreport.ReadyYes}
		if v.MappedAs != "" {
			part.What += " " + v.MappedAs
		}
		exposed, unknown := []string{}, []string{}
		for _, method := range v.Unlock {
			switch method.PublicKey {
			case scalar.Yes:
				exposed = addNew(exposed, method.Type)
			case scalar.Unknown:
				unknown = addNew(unknown, method.Detail)
			}
		}
		switch {
		case v.Unprotected:
			part.NotReady("protection is switched off, so the key is on the disk for anyone to read")
		case v.Unread != "":
			part.NotKnown(v.Unread)
		case len(exposed) > 0:
			part.NotReady("can be unlocked using public-key cryptography: " + strings.Join(exposed, ", "))
		case len(unknown) > 0:
			part.NotKnown(strings.Join(unknown, "; "))
		default:
			part.Why = "no unlock method uses public-key cryptography"
		}
		parts = append(parts, part)
	}
	if d.NotChecked != "" {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerDisk, What: "encrypted volumes", PostQuantum: hostreport.ReadyUnknown, Why: d.NotChecked})
	}
	if d.DisksNotReadable > 0 {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerDisk, What: wording.Count(d.DisksNotReadable, "disk") + " not readable",
			PostQuantum: hostreport.ReadyUnknown, Why: "run as root to look for encrypted volumes that are not open"})
	}
	return parts
}
