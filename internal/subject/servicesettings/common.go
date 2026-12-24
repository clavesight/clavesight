package servicesettings

// What more than one program needs.

import (
	"debug/elf"
	"net/netip"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// The words the answers share.
const (
	noMLKEM = "allows no ML-KEM group"
	noTLS13 = "switches TLS 1.3 off, which post-quantum key exchange needs"
	// Naming a group the library does not know stops some servers from
	// starting (nginx), so no fix says to add one without saying this.
	needsNewSSL = "if its TLS library is OpenSSL 3.5 or later (an older one does not know the name, and the server may not start)"
	addMLKEM    = "add `X25519MLKEM768` (or `SecP256r1MLKEM768`) to it " + needsNewSSL
	groupFix    = "remove the line, or " + addMLKEM
)

// groupList judges an OpenSSL list of key exchange groups. One with a
// variable in it is not judged.
func groupList(value string) (why, fix string) {
	if strings.Contains(value, "$") || opensslrules.AllowsMLKEM(value) {
		return "", ""
	}
	return noMLKEM, groupFix
}

// versionList judges a list of the versions switched on and off ("all
// -TLSv1.3"). versions is how the program reads it: apacheVersions or
// proftpdVersions.
func versionList(value string, versions func(string) []string) (why, fix string) {
	if strings.Contains(value, "$") || slices.Contains(versions(value), "TLSv1.3") {
		return "", ""
	}
	return noTLS13, "allow `TLSv1.3`, or remove the line"
}

// belowTLS13 are the names of the versions before TLS 1.3, for a setting that
// gives the highest one allowed.
var belowTLS13 = []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"}

// apacheAll is what Apache's "all" stands for.
var apacheAll = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// apacheVersions gives the versions Apache's SSLProtocol leaves on: "+name"
// adds one, "-name" takes one away, and a name alone replaces all that came
// before it, so that "TLSv1.3 TLSv1.2" leaves TLS 1.2 only (Apache warns that
// it "overrides already set parameter(s)"; ssl_engine_config.c of 2.4.62).
func apacheVersions(value string) []string { return versionsOn(value, true) }

// proftpdVersions is the same for ProFTPD's TLSProtocol, where a name alone
// adds to the others (mod_tls.c of 1.3.8).
func proftpdVersions(value string) []string { return versionsOn(value, false) }

// versionsOn reads a list of versions for the two above. replaces says what
// a name with no sign does.
func versionsOn(value string, replaces bool) []string {
	on := []string{}
	for _, word := range strings.Fields(value) {
		remove := strings.HasPrefix(word, "-")
		if replaces && !remove && !strings.HasPrefix(word, "+") {
			on = []string{}
		}
		word = strings.TrimLeft(word, "+-")
		names := []string{word}
		// ProFTPD's "SSLv23" means every version too.
		if strings.EqualFold(word, "all") || strings.EqualFold(word, "sslv23") {
			names = apacheAll
		}
		for _, name := range names {
			i := slices.IndexFunc(on, func(v string) bool { return strings.EqualFold(v, name) })
			switch {
			case remove && i >= 0:
				on = slices.Delete(on, i, i+1)
			case !remove && i < 0:
				// Spelt as Apache documents it, for the comparisons.
				if k := slices.IndexFunc(apacheAll, func(v string) bool { return strings.EqualFold(v, name) }); k >= 0 {
					name = apacheAll[k]
				}
				on = append(on, name)
			}
		}
	}
	return on
}

// programFolders are where a service's program is, if it is installed.
var programFolders = []string{"/usr/sbin", "/usr/local/sbin", "/usr/bin", "/usr/local/bin", "/sbin",
	"/usr/libexec", "/usr/local/libexec", "/usr/lib",
	"/usr/local/apache2/bin", // Apache's own image, or built from source
	"/opt/rabbitmq/sbin"}     // RabbitMQ's own image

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

// usesGnuTLS says whether one of the programs or libraries is built with
// GnuTLS, which ignores the settings made for OpenSSL. It reads the list of
// libraries each needs; nothing is run.
func usesGnuTLS(root string, files []string) bool {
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
		return err == nil && slices.ContainsFunc(needed, func(l string) bool { return strings.HasPrefix(l, "libgnutls") })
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

func IsOn(value string) bool {
	return slices.Contains([]string{"on", "true", "yes", "1"}, strings.ToLower(value))
}

func isOff(value string) bool {
	return slices.Contains([]string{"off", "false", "no", "0"}, strings.ToLower(value))
}
