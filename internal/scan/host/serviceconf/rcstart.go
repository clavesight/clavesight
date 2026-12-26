package serviceconf

// How FreeBSD's packages start Apache and ProFTPD: a script in rc.d, which takes the options
// from rc.conf ("apache24_flags"). Read from the scripts of apache24 2.4.66 and proftpd 1.3.9,
// 2026-12-26.

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// rcServices are the services by their main file. maybe are names that the script can add.
var rcServices = map[string]struct {
	name  string
	maybe []string
}{
	"/usr/local/etc/apache24/httpd.conf": {name: "apache24", maybe: []string{"NOHTTPACCEPT"}}, // it goes by a module of the kernel
	"/usr/local/etc/proftpd.conf":        {name: "proftpd"},
}

// rcStart gives the conditions of a service whose main file is given. known is false if it is
// not one of these, or not all of its options can be told.
func rcStart(root, main string) (c *conditions, known bool) {
	service, is := rcServices[main]
	if !is {
		return nil, false
	}
	if _, err := rootfs.Stat(root, "/usr/local/etc/rc.d/"+service.name); err != nil {
		return nil, false // started in some other way, as in a container
	}
	c = &conditions{names: map[string]defined{}, others: no}
	for _, name := range service.maybe {
		c.names[name] = maybe
	}
	flags, found := "", false
	for _, file := range []string{"/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.conf.d/" + service.name, "/usr/local/etc/rc.conf.d/" + service.name} {
		data, err := rootfs.ReadFile(root, file, maxFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || data == nil {
			return nil, false
		}
		found = found || file == "/etc/rc.conf"
		text := string(data)
		// With profiles there are several copies, each with options of its own.
		if profiles, plain := variableIn(text, []string{service.name + "_profiles"}); profiles != "" || !plain {
			return nil, false
		}
		value, plain := variableIn(text, []string{service.name + "_flags"})
		if !plain {
			return nil, false
		}
		if strings.Contains(text, service.name+"_flags=") { // the last one counts
			flags = value
		}
	}
	for _, name := range definedBy(strings.Fields(flags)) {
		c.names[name] = yes
	}
	return c, found
}
