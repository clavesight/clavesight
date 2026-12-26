package serviceconf

// The parts of a file that count only if a name is defined: "<IfDefine TLS>" of Apache and
// ProFTPD. A part that is switched off is passed over, or the scan would warn about
// certificate files that the server has no use for. (Red Hat's proftpd.conf has such a part
// for TLS.)
//
// A name is defined by a "Define" line before the part, or by "-D" where the service is
// started. That is known only of one that systemd starts as the distribution has it, and of
// FreeBSD's packages (rcstart.go). Where something is not known the part counts.
//
// Tried 2026-12-25 with Apache 2.4.63 and 2.4.66 and ProFTPD 1.3.9f, which agree: names have
// capitals, "!" turns the condition round, a line in an included file or a virtual host
// counts from there on, and "Define A B" defines A. Apache has "UnDefine" too, which also
// takes back a "-D".

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Start says how a distribution starts a service, and so where its "-D" options are.
type Start struct {
	Unit string // of systemd, without ".service"
	// Also are other names that the unit can have. Changes made under those count too.
	Also []string
	// Program is what the unit starts, without its folder. Another distribution's unit of
	// the same name can start something else: Ubuntu's httpd.service is a link to its
	// apache2.service, and SUSE's apache2.service has a script of its own (suse.go).
	Program string
	// Options are files with "VARIABLE=..." lines, each read if the unit names it.
	Options []string
	// Sourced is a file that a script reads which the unit starts, "" for none. Without
	// the file this is not the start that is meant here.
	Sourced   string
	Variables []string // the names of the variables with the options
	// Script works out what a script that the unit starts gives the service (suse.go), nil
	// if there is none. known is false if that cannot be told.
	Script func(root string) (given scriptStart, known bool)
}

// scriptStart is what a service is given when it is started, beyond its own files.
type scriptStart struct {
	names   []string           // the names that are defined
	modules map[string]defined // the modules that are loaded, nil if the files load them all
	also    []string           // files that it reads after its main one
}

// defined says whether a name is defined, or that nobody knows.
type defined int

const (
	no defined = iota
	maybe
	yes
)

// conditions follows the conditional parts of a configuration as it is read.
type conditions struct {
	names map[string]defined
	// others is what a name that is not in names is: no if all the options are known.
	others defined
	// modules are the modules loaded so far, nil for a service that has none.
	modules *moduleState
	// given is what a script gave the service, empty if none did.
	given scriptStart
}

// newConditions reads what is defined outside a configuration, whose main file is given.
func newConditions(root, main string, starts []Start) *conditions {
	if given, known := rcStart(root, main); known {
		return given
	}
	// A copy that was built by hand has its files elsewhere, and is started in another way.
	if strings.HasPrefix(main, "/etc/") && bootedWithSystemd(root) {
		for _, start := range starts {
			if given, known := start.defines(root); known {
				c := &conditions{names: map[string]defined{}, others: no, given: given}
				for _, name := range given.names {
					c.names[name] = yes
				}
				if start.Sourced != "" {
					c.names["FOREGROUND"] = maybe // Debian's script adds it in some cases
				}
				return c
			}
		}
	}
	return &conditions{names: map[string]defined{}, others: maybe}
}

// bootedWithSystemd says whether systemd starts the services, as sd_booted(3) tells it. In
// most containers it does not, though the unit and the options can be there with the
// package: whoever starts the container gives the options.
func bootedWithSystemd(root string) bool {
	info, err := rootfs.Stat(root, "/run/systemd/system")
	return err == nil && info.IsDir()
}

// defines gives the names that the service is started with. known is false if it is not
// started like this, or not all of it can be told.
func (s Start) defines(root string) (given scriptStart, known bool) {
	names, unit := []string{}, ""
	for _, folder := range []string{"/usr/lib/systemd/system/", "/lib/systemd/system/"} {
		if data, err := rootfs.ReadFile(root, folder+s.Unit+".service", maxFile); err == nil && data != nil {
			unit = string(data)
			break
		}
	}
	if unit == "" || s.changed(root) {
		return given, false
	}
	starts := false
	for line := range strings.Lines(unit) {
		key, value, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "ExecStart":
			command := strings.Fields(value)
			if starts || len(command) == 0 || path.Base(command[0]) != s.Program {
				return given, false
			}
			starts = true
			names = append(names, definedBy(command[1:])...)
		case "Environment":
			if strings.Contains(value, "-D") {
				return given, false
			}
		}
	}
	if !starts {
		return given, false
	}
	if s.Script != nil {
		if given, known = s.Script(root); !known {
			return given, false
		}
	}
	files := slices.DeleteFunc(slices.Clone(s.Options), func(file string) bool { return !strings.Contains(unit, file) })
	if s.Sourced != "" {
		files = append(files, s.Sourced)
	}
	for _, file := range files {
		data, err := rootfs.ReadFile(root, file, maxFile)
		if errors.Is(err, fs.ErrNotExist) && file != s.Sourced {
			continue // it need not be there
		}
		options, plain := variableIn(string(data), s.Variables)
		if err != nil || data == nil || !plain { // there is no data if it is too large
			return given, false
		}
		names = append(names, definedBy(strings.Fields(options))...)
	}
	given.names = append(given.names, names...)
	return given, true
}

// changed says whether the administrator has changed how the unit starts the service. A
// change of something else, such as a limit, does not matter.
func (s Start) changed(root string) bool {
	files := []string{}
	for _, folder := range []string{"/etc/systemd/system/", "/run/systemd/system/"} {
		for _, name := range append([]string{s.Unit}, s.Also...) {
			files = append(files, rootfs.Glob(root, folder+name+".service")...)
			files = append(files, rootfs.Glob(root, folder+name+".service.d/*.conf")...)
		}
	}
	for _, file := range files {
		data, err := rootfs.ReadFile(root, file, maxFile)
		if err != nil || strings.Contains(string(data), "Exec") || strings.Contains(string(data), "Environment") {
			return true
		}
	}
	return false
}

// variableIn gives the value of a variable in a file of "NAME=value" lines, the last one if
// there are several, and whether it is plain: one that a shell would work out is not.
func variableIn(text string, names []string) (value string, plain bool) {
	plain = true
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		for _, name := range names {
			if is, found := strings.CutPrefix(line, name+"="); found {
				// An open quote carries on in the next line.
				plain = !strings.ContainsAny(is, "$`\\") && strings.Count(is, `"`)%2 == 0 && strings.Count(is, "'")%2 == 0
				value = strings.NewReplacer(`"`, "", "'", "").Replace(is)
			}
		}
	}
	return value, plain
}

// definedBy gives the names that options define: "-DTLS", "-D TLS", "--define TLS" and
// "--define=TLS". The other options are not looked at.
func definedBy(options []string) []string {
	names := []string{}
	for i, option := range options {
		name, long := strings.CutPrefix(option, "--define=")
		switch {
		case long:
		case option == "-D" || option == "--define":
			if i+1 < len(options) {
				name = options[i+1]
			} else {
				name = ""
			}
		case strings.HasPrefix(option, "-D"):
			name = option[2:]
		default:
			name = ""
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// part is a conditional part that is open. on says whether it counts.
type part struct {
	tag string
	on  defined
}

// parts are the open conditional parts of one file.
type parts []part

// state is that of the innermost place: off if any part around it is.
func (p parts) state() defined {
	state := yes
	for _, one := range p {
		state = min(state, one.on)
	}
	return state
}

// conditionTag gives the name of a tag with a condition, "" for another. Those of
// <IfDefine> and <IfModule> are worked out (modules.go), and not <IfFile> and so on. What a <Macro>
// holds counts where it is used.
func conditionTag(word string) string {
	tag := strings.Trim(word, "</>")
	if strings.HasPrefix(word, "<") && (strings.HasPrefix(tag, "if") || tag == "macro") {
		return tag
	}
	return ""
}

// follow looks at one setting. It says whether to pass it over, because it is in a part that
// is switched off. The tags of such a part itself are not passed over.
func (c *conditions) follow(open *parts, word string, values []string) (skip bool) {
	state := open.state()
	if tag := conditionTag(word); tag != "" {
		if strings.HasPrefix(word, "</") {
			for i := len(*open) - 1; i >= 0; i-- { // one that is not open closes nothing
				if (*open)[i].tag == tag {
					*open = (*open)[:i]
					break
				}
			}
			return open.state() == no
		}
		if len(*open) < maxBlockDepth {
			on := maybe
			if tag == "ifdefine" {
				on = holds(strings.Join(values, " "), c.is)
			} else if tag == "ifmodule" && c.modules != nil {
				on = holds(strings.Join(values, " "), c.modules.has)
			}
			*open = append(*open, part{tag: tag, on: on})
		}
		return state == no
	}
	if state != no && len(values) > 0 {
		switch word {
		case "define":
			c.define(values[0], state)
		case "undefine":
			c.undefine(values[0], state)
		case "loadmodule":
			if c.modules != nil {
				c.modules.load(values, state)
			}
		}
	}
	return state == no
}

// define takes in a "Define" line, which is in a part of this state.
func (c *conditions) define(name string, state defined) {
	if strings.Contains(name, "$") { // it can be any name
		c.others = max(c.others, maybe)
		for known, is := range c.names {
			c.names[known] = max(is, maybe)
		}
		return
	}
	c.names[name] = max(c.is(name), state)
}

// undefine takes in an "UnDefine" line, likewise.
func (c *conditions) undefine(name string, state defined) {
	if strings.Contains(name, "$") {
		for known, is := range c.names {
			c.names[known] = min(is, maybe)
		}
		return
	}
	c.names[name] = min(c.is(name), yes-state)
}

// is says whether a name is defined.
func (c *conditions) is(name string) defined {
	if state, known := c.names[name]; known {
		return state
	}
	return c.others
}

// holds says whether the condition of a part does: "TLS>" or "!TLS>". is tells it of a name.
func holds(condition string, is func(name string) defined) defined {
	condition = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(condition), ">"))
	name, not := strings.CutPrefix(strings.Trim(condition, `"'`), "!")
	if name = strings.Trim(name, `"' `); name == "" || strings.Contains(name, "$") {
		return maybe
	}
	if not {
		return yes - is(name)
	}
	return is(name)
}

// unread takes in that some of the configuration could not be read.
func (c *conditions) unread() {
	if c != nil && c.modules != nil {
		c.modules.unsure = true
	}
}
