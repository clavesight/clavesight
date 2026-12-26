package servicesettings

// What the reading of more than one program needs.

import (
	"debug/elf"
	"net/netip"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// programFolders are where a service's program is, if it is installed.
var programFolders = []string{"/usr/sbin", "/usr/local/sbin", "/usr/bin", "/usr/local/bin", "/sbin",
	"/usr/libexec", "/usr/local/libexec", "/usr/lib",
	"/usr/local/apache2/bin", // Apache's own image, or built from source
	"/opt/rabbitmq/sbin"}

// programFiles lists where the programs are.
func programFiles(root string, programs []string) []string {
	found := []string{}
	for _, program := range programs {
		for _, folder := range programFolders {
			// A folder may have the name too: /usr/lib/prosody holds its code.
			if file, err := rootfs.Stat(root, folder+"/"+program); err == nil && !file.IsDir() {
				found = append(found, folder+"/"+program)
			}
		}
	}
	return found
}

// installed says whether one of the programs is there: a configuration left
// behind by a removed service is not read.
func installed(root string, programs []string) bool {
	return len(programFiles(root, programs)) > 0
}

// programFilesOf lists where a service's programs are. For settings that a running program was
// told of it is that program, which can be anywhere.
func programFilesOf(root string, layout serviceconf.Layout) []string {
	if layout.Program != "" {
		return []string{layout.Program}
	}
	return programFiles(root, layout.Programs)
}

// usesGnuTLS says whether one of the programs or libraries is built with
// GnuTLS, which ignores the settings made for OpenSSL. It reads the list of
// libraries each needs; nothing is run.
func usesGnuTLS(root string, files []string) bool {
	return usesLibrary(root, files, "libgnutls")
}

// usesLibrary says whether one of the programs or libraries needs a library whose file name
// starts as given. One that has it built in does not.
func usesLibrary(root string, files []string, library string) bool {
	return slices.ContainsFunc(files, func(name string) bool {
		f, err := regularfile.Open(rootfs.Locate(root, name))
		if err != nil {
			return false
		}
		defer f.Close()
		program, err := elf.NewFile(f)
		if err != nil {
			return false
		}
		needed, err := program.ImportedLibraries()
		return err == nil && slices.ContainsFunc(needed, func(l string) bool { return strings.HasPrefix(l, library) })
	})
}

// effective is the last value of each setting of a configuration.
type effective map[string]servicereport.Setting

// add reads the lines of a configuration into the values. key gives the name
// a setting is kept under, for a program that takes one setting by two names
// (nil: its own); the setting keeps the name as written.
func (e effective) add(config *serviceconf.Config, key func(string) string) {
	for _, line := range config.InOrder() {
		word := line.Word
		if key != nil {
			word = key(word)
		}
		e[word] = settingOf(line)
	}
}

// settingOf makes a setting of a line, as written.
func settingOf(line serviceconf.PlacedLine) servicereport.Setting {
	return servicereport.Setting{File: line.Path, Line: line.Number, Name: line.Word, Value: lineValue(line.Line)}
}

// lineValue is what a line sets, without a comment after it.
func lineValue(line serviceconf.Line) string {
	values := line.Values
	// A comment can follow a tab, which the reader leaves in.
	if i := slices.IndexFunc(values, func(v string) bool { return strings.HasPrefix(v, "#") }); i >= 0 {
		values = values[:i]
	}
	return strings.Join(values, " ")
}

// localOnly says whether a list of addresses to listen on has none that
// other machines can reach. All of 127.0.0.0/8 is this machine.
func localOnly(addresses string) bool {
	for _, address := range strings.FieldsFunc(addresses, func(r rune) bool { return r == ',' || r == ' ' }) {
		address = strings.Trim(address, `'"`)
		if ip, err := netip.ParseAddr(address); address != "localhost" && (err != nil || !ip.IsLoopback()) {
			return false
		}
	}
	return true
}

func isOff(value string) bool {
	return slices.Contains([]string{"off", "false", "no", "0"}, strings.ToLower(value))
}
