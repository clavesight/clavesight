package serviceconf

// Exim's configuration, which goes through a step of its own before it is read: names that
// stand for a text (macros), parts that count only if such a name is defined, and lines that
// carry on. Debian's is one file for every kind of mail server, with a part for each:
//
//	DCconfig_local=1
//	.ifdef DCconfig_internet
//	dnslookup:
//	  transport = remote_smtp
//	.endif
//
// Tried 2026-12-25 with 4.99.1 (Ubuntu 26.04), with "exim4 -C FILE -bP tls_require_ciphers":
//
//   - A macro counts from the line that defines it on, also in the files included after it.
//     Its name is replaced inside longer words too, so ".ifdef AABB" holds if AA is defined.
//   - The text of a macro is worked out where it is defined, and once more where it is used.
//   - "AA == text" gives a macro another text. ("AA = text" for a second time is an error.)
//   - ".elifdef", ".elifndef" and ".else" count if no part before them did.
//   - A part that is off can be in the middle of a line that carries on, as can a comment.
//   - Exim defines names of its own, which start with "_" (_HAVE_GNUTLS). Which ones depends on
//     how it was built: Layout.Own has those that are known, and of another both ".ifdef" and
//     ".ifndef" count.
//
// A macro can also be defined with "-D" where Exim is started, which is seen of one that runs
// (given.go). Otherwise the name counts as not defined: Exim's own later steps would not have it
// either, unless each is started with it.

import (
	"iter"
	"regexp"
	"slices"
	"strings"
)

const (
	// maxMacros is how many macros are followed (Debian's configuration has about 60), and
	// maxMacroLine how long a line may become by them.
	maxMacros    = 500
	maxMacroLine = 1 << 16
)

// eximMacros are the macros defined so far, in all the files.
type eximMacros struct {
	names  []string // in the order of their definition, which is that of replacing them
	values map[string]string
	unsure map[string]bool // defined in a part that may be off
	own    map[string]bool // Layout.Own
	// given are the names from the command line (-D). They count as defined, and no line of
	// the files can change them. Their values are not kept, so the names stay in the text.
	given []string
}

var (
	// macroLine is a line that defines a macro.
	macroLine = regexp.MustCompile(`^([A-Z][A-Za-z0-9_]*)[ \t]*(==?)[ \t]*`)
	// ownMacro finds a name that Exim itself may define.
	ownMacro = regexp.MustCompile(`\b_[A-Z][A-Za-z0-9_]*`)
	// leftMacro is a file name that starts with a macro nobody defined.
	leftMacro = regexp.MustCompile(`^[A-Z][A-Z0-9_]{3,}(/|$)`)
)

// define takes in a definition. again says that it may replace one ("==").
func (m *eximMacros) define(name, value string, again bool, state defined) {
	if slices.Contains(m.given, name) {
		return
	}
	_, known := m.values[name]
	switch {
	case !known && len(m.names) < maxMacros:
		m.names = append(m.names, name)
		m.values[name] = value
		m.unsure[name] = state != yes
	case known && state == yes && (again || m.unsure[name]):
		m.values[name] = value
		m.unsure[name] = false
	}
}

// replace puts the macros' texts in the place of their names.
func (m *eximMacros) replace(text string) string {
	for _, name := range m.names {
		value := m.values[name]
		// Macros made of macros can grow without end.
		if n := strings.Count(text, name); n > 0 && len(text)+n*len(value) <= maxMacroLine {
			text = strings.ReplaceAll(text, name, value)
		}
	}
	return text
}

// is says whether the text of an ".ifdef" holds the name of a macro.
func (m *eximMacros) is(text string) defined {
	found := no
	if slices.ContainsFunc(m.given, func(name string) bool { return strings.Contains(text, name) }) {
		return yes
	}
	for _, name := range m.names {
		if strings.Contains(text, name) {
			if !m.unsure[name] {
				return yes
			}
			found = maybe
		}
	}
	for _, name := range ownMacro.FindAllString(text, -1) {
		switch is, known := m.own[name]; {
		case is:
			return yes
		case !known:
			found = maybe
		}
	}
	return found
}

// eximPart is a conditional part that is open.
type eximPart struct {
	on    defined // whether the branch that is being read counts
	taken defined // whether this one or one before it does
}

// eximParts are the open conditional parts of one file.
type eximParts []eximPart

// state is that of the innermost place: off if any part around it is.
func (p eximParts) state() defined {
	state := yes
	for _, one := range p {
		state = min(state, one.on)
	}
	return state
}

// follow takes in a line that starts or ends a part, and says whether it was one.
func (p *eximParts) follow(line string, macros *eximMacros) bool {
	word, text, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
	last := len(*p) - 1
	holds := func() defined { return macros.is(text) }
	branch := func(on defined) {
		if last >= 0 {
			part := &(*p)[last]
			part.on = min(on, yes-part.taken)
			part.taken = max(part.taken, part.on)
		}
	}
	open := func(on defined) {
		if len(*p) < maxBlockDepth {
			*p = append(*p, eximPart{on: on, taken: on})
		}
	}
	switch word {
	case ".ifdef":
		open(holds())
	case ".ifndef":
		open(yes - holds())
	case ".elifdef":
		branch(holds())
	case ".elifndef":
		branch(yes - holds())
	case ".else":
		branch(yes)
	case ".endif":
		if last >= 0 {
			*p = (*p)[:last]
		}
	default:
		return false
	}
	return true
}

// eximSettings gives the settings of one file that count, with the macros replaced. Each is
// worked out only when it is asked for, as a file included before it can define macros.
func (c *Config) eximSettings(lines []string) iter.Seq[setting] {
	if c.exim == nil {
		c.exim = &eximMacros{values: map[string]string{}, unsure: map[string]bool{}, own: c.layout.Own, given: c.layout.defined}
	}
	return func(yield func(setting) bool) {
		var open eximParts
		// The line being put together, and what it defines if it is a macro's.
		text, start, macro, again, state := "", 0, "", false, yes
		finish := func() bool {
			line, name := text, macro
			text, macro = "", ""
			if start == 0 {
				return true
			}
			number := start
			start = 0
			if name != "" {
				c.exim.define(name, strings.TrimSpace(line), again, state)
				return true
			}
			// "hide" keeps a setting out of what Exim shows to ordinary users.
			if rest, hidden := strings.CutPrefix(line, "hide "); hidden {
				line = strings.TrimSpace(rest)
			}
			word, values := splitLine(line, false)
			return word == "" || yield(setting{word: word, values: values, number: number})
		}
		for i, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || open.follow(line, c.exim) {
				continue
			}
			now := open.state()
			if now == no {
				continue
			}
			if start == 0 {
				start, state = i+1, now
				if found := macroLine.FindStringSubmatch(line); found != nil {
					macro, again, line = found[1], found[2] == "==", line[len(found[0]):]
				}
			}
			line, carriesOn := strings.CutSuffix(c.exim.replace(line), `\`)
			if len(text)+len(line) <= maxMacroLine {
				text += line
			}
			if !carriesOn && !finish() {
				return
			}
		}
		finish()
	}
}
