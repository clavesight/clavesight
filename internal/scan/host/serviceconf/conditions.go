package serviceconf

// The parts of a file that count only if a name is defined: ProFTPD's <IfDefine TLS>. A
// part that is switched off is passed over, or the scan would warn about certificate files
// that the server has no use for. (Red Hat's proftpd.conf has such a part for TLS.)
//
// A name is defined by a "Define" line before the part, or by "-D" where the service is
// started. That is known only from the file that a distribution keeps the options in.
// Where something is not known the part counts, as it did before.
//
// Tried 2026-12-25 with ProFTPD 1.3.9f: names have capitals, "!" turns the condition
// round, an included file's names count from there on, and "Define A B" defines A.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Conditions says how a service's names are defined outside its configuration.
type Conditions struct {
	// Options are the files that hold the options it is started with, as
	// "VARIABLE=..." lines, and Variables the names of the variables.
	Options   []string
	Variables []string
	// Units are what an administrator starts it with in another way. If one is there,
	// the options are not known.
	Units []string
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
}

// newConditions reads what is defined outside the configuration.
func newConditions(root string, layout Conditions) *conditions {
	c := &conditions{names: map[string]defined{}, others: maybe}
	for _, unit := range layout.Units {
		if len(rootfs.Glob(root, unit)) > 0 {
			return c
		}
	}
	for _, file := range layout.Options {
		data, err := rootfs.ReadFile(root, file, maxFile)
		if err != nil || data == nil {
			continue
		}
		options, plain := variableIn(string(data), layout.Variables)
		if !plain {
			return c
		}
		for _, name := range definedBy(strings.Fields(options)) {
			c.names[name] = yes
		}
		c.others = no
		return c
	}
	return c
}

// variableIn gives the value of a variable in a file of "NAME=value" lines, the last one if
// there are several, and whether it is plain: one that a shell would work out is not.
func variableIn(text string, names []string) (value string, plain bool) {
	plain = true
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		for _, name := range names {
			if is, found := strings.CutPrefix(line, name+"="); found {
				plain = !strings.ContainsAny(is, "$`\\")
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

const (
	ifDefine = "ifdefine"
	ifModule = "ifmodule" // which modules there are is not known
)

// follow looks at one setting. It says whether to pass it over, because it is in a part that
// is switched off.
func (c *conditions) follow(open *parts, word string, values []string) (skip bool) {
	before := open.state()
	switch tag := strings.Trim(word, "</>"); {
	case tag != ifDefine && tag != ifModule:
	case strings.HasPrefix(word, "</"):
		for i := len(*open) - 1; i >= 0; i-- { // one that is not open closes nothing
			if (*open)[i].tag == tag {
				*open = (*open)[:i]
				break
			}
		}
		return before == no
	case strings.HasPrefix(word, "<") && len(*open) < maxBlockDepth:
		on := maybe
		if tag == ifDefine {
			on = c.holds(strings.Join(values, " "))
		}
		*open = append(*open, part{tag: tag, on: on})
		return before == no
	}
	if before == no {
		return true
	}
	if word == "define" && len(values) > 0 && before > c.is(values[0]) {
		c.names[values[0]] = before
	}
	return false
}

// is says whether a name is defined.
func (c *conditions) is(name string) defined {
	if state, known := c.names[name]; known {
		return state
	}
	return c.others
}

// holds says whether the condition of a part does: "TLS>" or "!TLS>".
func (c *conditions) holds(condition string) defined {
	condition = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(condition), ">"))
	name, not := strings.CutPrefix(strings.Trim(condition, `"'`), "!")
	if name = strings.Trim(name, `"' `); name == "" {
		return maybe
	}
	if not {
		return yes - c.is(name)
	}
	return c.is(name)
}
