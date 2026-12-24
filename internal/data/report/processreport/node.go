package processreport

// Node.js, which takes options from an environment variable as well as from its
// command line (of which nothing is read).

import (
	"regexp"
	"strings"
)

// NodeOptionsVariable is that variable.
const NodeOptionsVariable = "NODE_OPTIONS"

// nodeName is Node.js's file: "node", "nodejs" (Debian), "node-24" (Red Hat) or
// "node24", and "node.exe" on Windows.
var nodeName = regexp.MustCompile(`^node(js)?(-?[0-9]+)?(\.exe)?$`)

// IsNode says whether the program is Node.js, by its name.
func (p Program) IsNode() bool { return nodeName.MatchString(p.Name) }

// NodeOptions splits a NODE_OPTIONS as Node.js does. Only spaces divide it, a part in
// double quotes is one, and in quotes "\" keeps the next character as it is. An
// option's name is given with "-" for "_", as Node.js takes both. There are none if a
// quote is not closed: Node.js then does not start.
func NodeOptions(value string) []string {
	options := []string{}
	var word strings.Builder
	quoted, started := false, false
	end := func() {
		if started {
			options = append(options, nodeOption(word.String()))
		}
		word.Reset()
		started = false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			quoted, started = !quoted, true
		case c == ' ' && !quoted:
			end()
		case c == '\\' && quoted && i+1 < len(value):
			i++
			word.WriteByte(value[i])
		default:
			word.WriteByte(c)
			started = true
		}
	}
	if quoted {
		return []string{}
	}
	end()
	return options
}

// nodeOption puts the name of an option in its usual spelling.
func nodeOption(option string) string {
	if !strings.HasPrefix(option, "--") {
		return option // a value on its own
	}
	name, value, found := strings.Cut(option, "=")
	name = strings.ReplaceAll(name, "_", "-")
	if found {
		return name + "=" + value
	}
	return name
}
