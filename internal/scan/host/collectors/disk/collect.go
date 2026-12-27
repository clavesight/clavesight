// Package disk reads the machine's encrypted volumes (diskcrypt/: LUKS on
// Linux, BitLocker on Windows) and puts them in the report (this file). They are
// judged from the report, by subject/disk.
package disk

import (
	"errors"
	"io/fs"
	"runtime"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/disk/diskcrypt"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the encrypted volumes. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect lists the encrypted volumes of a Linux or Windows machine. It looks
// only at the real machine (root "/" on Linux, "" on Windows), never at the
// sample files of a test.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	if !(runtime.GOOS == "linux" && root == "/") && !(runtime.GOOS == "windows" && root == "") && !(runtime.GOOS == "freebsd" && root == "/") {
		return
	}
	var result diskcrypt.Result
	var err error
	switch runtime.GOOS {
	case "windows":
		result, err = diskcrypt.ReadBitLocker()
	case "freebsd":
		result, err = diskcrypt.ReadGELI()
	default:
		result, err = diskcrypt.Read(root)
	}
	encrypted, zfsErr := diskcrypt.ReadZFS()
	addZFS(report, &result, encrypted, zfsErr)
	record(report, result, err)
}

// addZFS adds the encrypted datasets, or says that they could not be listed.
func addZFS(report *hostreport.Report, result *diskcrypt.Result, encrypted []diskcrypt.Volume, err error) {
	result.Volumes = append(result.Volumes, encrypted...)
	switch {
	case errors.Is(err, fs.ErrPermission):
		result.Unreadable++
	case err != nil:
		report.Problems = append(report.Problems, "could not list the encrypted ZFS datasets: "+err.Error())
	}
}

// record puts what was read in the report. It is apart from Collect so that a
// test needs no encrypted disk.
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
			Cipher: found.Cipher, KeyBits: scalar.Bits(found.KeyBits), Unprotected: found.Unprotected, Unread: found.Unread, HeaderFile: found.HeaderFile, Unlock: []diskreport.UnlockMethod{}}
		switch found.Format {
		case diskreport.ZFS:
			volume.SameKey = found.SameKey
			volume.Algorithm, volume.Primitives, volume.KeyBits = diskreport.ZFSCipherName(found.Cipher)
		case diskreport.GELI:
			volume.Algorithm, volume.Primitives = diskreport.GELICipherName(found.Cipher, found.Check, found.KeyBits)
		default:
			volume.Algorithm, volume.Primitives = diskreport.CipherName(found.Cipher, found.KeyBits)
		}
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
