package sysconfig

// Whether the OpenSSH server is set to start: with the machine, or when somebody
// connects. A server that is neither running nor set to start cannot be reached.
//
// Each system keeps this in files that everybody may read. Tried 2026-12-25 on Ubuntu
// 26.04, AlmaLinux 10, FreeBSD and macOS 26 by switching the service off and on.
// Windows keeps it in the registry (see collectors/openssh).

import (
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxStartFile is far more than a unit or rc.conf holds.
const maxStartFile = 1 << 20

// SSHDStarts says whether the sshd at a path is set to start on a system (as
// runtime.GOOS names it): opensshreport.StartsYes, StartsNo or "" if not known.
func SSHDStarts(root, system, program string) string {
	switch system {
	case "linux":
		return systemdStarts(root, program)
	case "freebsd":
		return rcConfStarts(root, program)
	case "darwin":
		return launchdStarts(root, program)
	}
	return ""
}

func startsIf(yes bool) string {
	if yes {
		return opensshreport.StartsYes
	}
	return opensshreport.StartsNo
}

// unitFolders are where systemd looks for a unit: the first that has it wins.
var unitFolders = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// systemdStarts looks through the units that a target starts, for a service that
// runs the program, or a socket whose service does (Ubuntu's way: systemd listens,
// and starts sshd for the first connection).
//
// The units that systemd makes itself, in /run/systemd/generator, are not looked at.
// Its sshd-unix-local.socket and sshd-vsock.socket are on wherever sshd is
// installed, and can only be reached from the machine itself or its hypervisor.
func systemdStarts(root, program string) string {
	if info, err := rootfs.Stat(root, "/run/systemd/system"); err != nil || !info.IsDir() {
		return "" // started by something else, as in a container
	}
	seen := map[string]bool{}
	for _, folder := range unitFolders {
		for _, wants := range []string{"wants", "requires", "upholds"} {
			for _, link := range rootfs.Glob(root, folder+"/*.target."+wants+"/*") {
				name := path.Base(filepath.ToSlash(link))
				if seen[name] {
					continue
				}
				seen[name] = true
				runs, err := unitRuns(root, name, program)
				if err != nil {
					return "" // one that cannot be read may be the one
				}
				if runs {
					return opensshreport.StartsYes
				}
			}
		}
	}
	return opensshreport.StartsNo
}

// unitRuns says whether a unit starts the program.
func unitRuns(root, name, program string) (bool, error) {
	switch path.Ext(name) {
	case ".service":
		text, err := unitText(root, name)
		return runsProgram(text, program), err
	case ".socket":
		text, err := unitText(root, name)
		if err != nil {
			return false, err
		}
		base := strings.TrimSuffix(name, ".socket")
		services := []string{base + ".service", base + "@.service"} // the second with Accept=yes
		for _, line := range strings.Split(text, "\n") {
			if service, ok := strings.CutPrefix(strings.TrimSpace(line), "Service="); ok {
				services = append(services, strings.TrimSpace(service))
			}
		}
		for _, service := range services {
			text, err := unitText(root, service)
			if err != nil || runsProgram(text, program) {
				return err == nil, err
			}
		}
	}
	return false, nil
}

// unitText is a unit's file and the additions to it, "" if there is none or it is
// masked (a link to /dev/null).
func unitText(root, name string) (string, error) {
	names := []string{name}
	if before, after, found := strings.Cut(name, "@"); found && !strings.HasPrefix(after, ".") {
		names = append(names, before+"@"+path.Ext(name)) // "ssh@a.service" is made from "ssh@.service"
	}
	text := ""
	additions := []string{}
	for _, name := range names {
		found := false
		for _, folder := range unitFolders {
			file := folder + "/" + name
			if info, err := rootfs.Stat(root, file); err == nil && !found {
				found = true
				if info.Mode().IsRegular() {
					data, err := rootfs.ReadFile(root, file, maxStartFile)
					if err != nil {
						return "", err
					}
					text += string(data) + "\n"
				}
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			additions = append(additions, rootfs.Glob(root, file+".d/*.conf")...)
		}
	}
	// They count after the file itself, wherever they are, in the order of their names.
	slices.SortStableFunc(additions, func(a, b string) int {
		return strings.Compare(path.Base(filepath.ToSlash(a)), path.Base(filepath.ToSlash(b)))
	})
	for _, addition := range additions {
		data, err := rootfs.ReadFile(root, addition, maxStartFile)
		if err != nil {
			return "", err
		}
		text += string(data) + "\n"
	}
	return text, nil
}

// runsProgram says whether an Exec line of a unit has the program in it. The
// characters before a path ("-", "@" and others) say how to run it.
func runsProgram(text, program string) bool {
	for _, line := range strings.Split(text, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if strings.TrimSpace(key) != "ExecStart" {
			continue
		}
		if slices.ContainsFunc(strings.Fields(value), func(word string) bool {
			word = strings.Trim(strings.TrimLeft(word, "-@:+!|"), `"'`)
			// Fedora has /usr/sbin and /usr/bin as one folder.
			return word == program || path.Dir(program) == "/usr/sbin" && word == "/usr/bin/"+path.Base(program)
		}) {
			return true
		}
	}
	return false
}

// rcConfStarts reads FreeBSD's rc.conf: the base system's server is switched on
// with sshd_enable, the port's with openssh_enable. Both are off by default.
func rcConfStarts(root, program string) string {
	service := "sshd"
	if strings.HasPrefix(program, "/usr/local/") {
		service = "openssh"
	}
	on := false
	for _, file := range []string{"/etc/defaults/rc.conf", "/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.conf.d/" + service, "/usr/local/etc/rc.conf.d/" + service} {
		data, err := rootfs.ReadFile(root, file, maxStartFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(data), "\n") {
			name, value, found := strings.Cut(strings.TrimSpace(line), "=")
			if !found || name != service+"_enable" {
				continue
			}
			value, _, _ = strings.Cut(value, "#")
			switch strings.ToLower(strings.Trim(strings.TrimSpace(value), `"'`)) {
			case "yes", "true", "on", "1": // as rc.subr's checkyesno has it
				on = true
			default:
				on = false
			}
		}
	}
	return startsIf(on)
}

// launchdStarts reads macOS's list of the services switched on and off ("Remote
// Login" in System Settings). Its own sshd is off unless the list says otherwise.
func launchdStarts(root, program string) string {
	if program != "/usr/sbin/sshd" {
		return "" // Homebrew's, for example: its service can have any name
	}
	data, err := rootfs.ReadFile(root, "/private/var/db/com.apple.xpc.launchd/disabled.plist", maxStartFile)
	if errors.Is(err, fs.ErrNotExist) {
		return opensshreport.StartsNo
	}
	if err != nil {
		return ""
	}
	decoder, key, last := xml.NewDecoder(strings.NewReader(string(data))), "", false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return opensshreport.StartsNo
		}
		if err != nil {
			return "" // not XML
		}
		switch token := token.(type) {
		case xml.StartElement:
			last = token.Name.Local == "key"
			if key == "com.openssh.sshd" && !last {
				return startsIf(token.Name.Local == "false") // it says "disabled"
			}
			if last {
				key = ""
			}
		case xml.CharData:
			if last {
				key += string(token)
			}
		case xml.EndElement:
			last = false
		}
	}
}
