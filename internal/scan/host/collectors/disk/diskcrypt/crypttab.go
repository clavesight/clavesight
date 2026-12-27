package diskcrypt

// This file finds the LUKS headers that are not on their volume. The volume then looks like
// random data, and only /etc/crypttab, which lists what to open when the machine starts, says
// where the header is:
//
//	data  /dev/disk/by-partuuid/1234  /etc/key  luks,header=/etc/luks/data.img

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// headers are the files with the headers of volumes: by the name a volume is opened under, and
// by the name of its partition ("sda3").
type headers struct{ byName, byPartition map[string]string }

// of gives the header file of a partition, which is open under a name ("" if it is not).
func (h headers) of(partition, openAs string) string {
	if openAs != "" {
		return h.byName[openAs]
	}
	return h.byPartition[partition]
}

// headersElsewhere reads crypttab. An entry whose header is on a disk that has to be mounted
// first ("header=/file:UUID=...") is left out.
func headersElsewhere(root string) headers {
	found := headers{map[string]string{}, map[string]string{}}
	data, err := regularfile.Read(filepath.Join(root, "etc/crypttab"))
	if err != nil {
		return found
	}
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 4 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		for option := range strings.SplitSeq(fields[3], ",") {
			header, is := strings.CutPrefix(option, "header=")
			if !is || !path.IsAbs(header) {
				continue
			}
			// A pipe, say, would never end.
			info, err := os.Stat(filepath.Join(root, header))
			if err != nil || !info.Mode().IsRegular() && info.Mode().Type() != os.ModeDevice {
				continue
			}
			found.byName[fields[0]] = header
			if partition := partitionOf(root, fields[1]); partition != "" {
				found.byPartition[partition] = header
			}
		}
	}
	return found
}

// partitionOf gives the name of the partition that crypttab names by a file in /dev or by one
// of its numbers, "" if it is not there.
func partitionOf(root, device string) string {
	if kind, value, is := strings.Cut(device, "="); is {
		folder := map[string]string{"UUID": "by-uuid", "PARTUUID": "by-partuuid", "LABEL": "by-label", "PARTLABEL": "by-partlabel", "ID": "by-id"}[kind]
		if folder == "" {
			return ""
		}
		device = "/dev/disk/" + folder + "/" + strings.Trim(value, `"`)
	}
	if !strings.HasPrefix(path.Clean(device), "/dev/") {
		return ""
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, device))
	if err != nil {
		return ""
	}
	return filepath.Base(real)
}
