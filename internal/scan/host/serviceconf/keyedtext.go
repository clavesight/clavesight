package serviceconf

// The settings of a YAML or TOML file, each with the keys that lead to it and
// its line. It is not a full reader of either: those are third-party
// packages, which are not used. It understands what people write in a service's
// configuration, and leaves out the rest without guessing:
//
//	tls:                              [tls.options.modern]
//	  options:                          minVersion = "VersionTLS12"
//	    modern:                         curvePreferences = [
//	      minVersion: VersionTLS12        "X25519MLKEM768",
//	      curvePreferences:             ]
//	        - X25519MLKEM768
//
// YAML's maps in braces, and with them JSON, are read by flowtext.go. Not read:
// YAML's aliases ("*name", which stand for something written elsewhere) and text over
// several lines, and TOML's tables in braces.

import "strings"

// keyedSetting is one setting: a value, or a list of them.
type keyedSetting struct {
	keys   []string // "tls", "options", "modern", "minVersion", as written
	values []string // without their quotes
	line   int      // where the setting starts, from 1

	// ids are the maps the setting is in, the outermost first: a number for each,
	// which tells two maps with the same keys apart. YAML only.
	ids []int
	// unread is true for a value that is there and is not understood, such as an
	// alias. YAML only.
	unread bool
}

// keyLevel is a YAML key that holds others, and how far in it is written.
type keyLevel struct {
	indent int
	key    string
	line   int
	id     int // of the map it holds
	item   int // of the map in its list ("- name: x") that is being read, 0 for none
}

// yamlSettings reads a YAML file. A list written with "-" is one setting, on
// the line of its key.
func yamlSettings(text string) []keyedSetting {
	found := []keyedSetting{}
	stack := []keyLevel{}
	list := -1 // the setting the last "- item" went to, by its place in found
	lines := strings.Split(text, "\n")
	starts := make([]int, len(lines)) // where each line is in the text
	for i := 1; i < len(lines); i++ {
		starts[i] = starts[i-1] + len(lines[i-1]) + 1
	}
	nextID := 0
	unclosed := false // brackets with no end: no more are looked for, as each would be read to the end
	// flow reads the brackets on line i after so many bytes of it. It gives the last
	// line they are on.
	flow := func(i, column int, keys []string, ids []int) (last int, ok bool) {
		if unclosed {
			return i, false
		}
		settings, _, end, ok := readFlow(text, starts[i]+column, i+1, keys, ids, &nextID)
		if !ok {
			unclosed = true
			return i, false
		}
		found = append(found, settings...)
		return end - 1, true
	}
	for i := 0; i < len(lines); i++ {
		number := i + 1
		line := strings.TrimRight(lines[i], " \t\r")
		content := strings.TrimLeft(line, " ")
		indent := len(line) - len(content)
		switch {
		case content == "" || content[0] == '#':
			continue
		case content == "---":
			stack, list = stack[:0], -1
			continue
		}
		if item, isItem := strings.CutPrefix(content, "- "); isItem {
			// A list may stand as far in as the key it belongs to.
			for len(stack) > 0 && stack[len(stack)-1].indent > indent {
				stack, list = stack[:len(stack)-1], -1
			}
			if isMap(strings.TrimLeft(item, " ")) {
				i, _ = flow(i, len(line)-len(strings.TrimLeft(item, " ")), keysOf(stack), idsOf(stack))
				continue
			}
			key, _, _ := cutYAML(item)
			if key == "" {
				if len(stack) == 0 {
					continue
				}
				if list < 0 {
					list = len(found)
					found = append(found, keyedSetting{keys: keysOf(stack), ids: idsOf(stack[:len(stack)-1]), line: stack[len(stack)-1].line})
				}
				found[list].values = append(found[list].values, plainValue(item))
				continue
			}
			// "- name: x" starts a map inside the list.
			if len(stack) > 0 {
				nextID++
				stack[len(stack)-1].item = nextID
			}
			content = strings.TrimLeft(item, " ")
			indent = len(line) - len(content)
		}
		if isMap(content) { // the whole file, if it is JSON
			i, _ = flow(i, indent, keysOf(stack), idsOf(stack))
			continue
		}
		key, value, isSetting := cutYAML(content)
		if !isSetting {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		list = -1
		if value != "" && value[0] == '&' { // "&name" names what follows, for an alias
			_, value, _ = strings.Cut(value, " ")
			value = strings.TrimSpace(value)
		}
		if value == "" {
			nextID++
			stack = append(stack, keyLevel{indent: indent, key: key, line: number, id: nextID})
			continue
		}
		setting := keyedSetting{keys: append(keysOf(stack), key), ids: idsOf(stack), line: number}
		if value[0] == '|' || value[0] == '>' { // text over the next lines
			for i+1 < len(lines) && (strings.TrimSpace(lines[i+1]) == "" || len(lines[i+1])-len(strings.TrimLeft(lines[i+1], " ")) > indent) {
				i++
			}
			setting.unread = true
			found = append(found, setting)
			continue
		}
		joined, last := joinList(value, lines, i)
		values, understood := valuesOf(joined)
		if isMap(value) || value[0] == '[' && (!understood || strings.ContainsAny(joined[1:], "[{")) {
			// A map, or a list with maps in it or a very long one.
			colon := indent + strings.LastIndex(content[:len(content)-len(afterKey(content))], ":")
			if last, ok := flow(i, colon+1, setting.keys, setting.ids); ok {
				i = last
				continue
			}
			understood = false
		}
		if understood {
			i, setting.values = last, values
		} else {
			setting.unread = true
		}
		found = append(found, setting)
	}
	return found
}

// isMap says whether a value is a map in braces. "{{" starts a template.
func isMap(value string) bool {
	return strings.HasPrefix(value, "{") && !strings.HasPrefix(value, "{{")
}

// afterKey is what follows the colon of "key: value", with any comment.
func afterKey(text string) string {
	end := 0
	if text[0] == '"' || text[0] == '\'' {
		end = 1 + lengthTo(text[1:], text[0])
	}
	_, after, _ := strings.Cut(text[end:], ":")
	return after
}

// idsOf gives the numbers of the maps that are open.
func idsOf(stack []keyLevel) []int {
	ids := []int{}
	for _, level := range stack {
		ids = append(ids, level.id)
		if level.item != 0 {
			ids = append(ids, level.item)
		}
	}
	return ids
}

// cutYAML splits "key: value". The value is empty for a key that holds others.
// ok is false for text that is not a key.
func cutYAML(text string) (key, value string, ok bool) {
	end := 0
	if text != "" && (text[0] == '"' || text[0] == '\'') {
		end = 1 + lengthTo(text[1:], text[0])
	}
	colon := strings.Index(text[end:], ":")
	if colon < 0 {
		return "", "", false
	}
	key, value = text[:end+colon], text[end+colon+1:]
	if value != "" && value[0] != ' ' && value[0] != '\t' {
		return "", "", false // "http://x" or "a:b" is text
	}
	return unquoted(key), valueAlone(strings.TrimSpace(value)), true
}

// keysOf gives the names of the keys that are open.
func keysOf(stack []keyLevel) []string {
	keys := make([]string, 0, len(stack)+1)
	for _, level := range stack {
		keys = append(keys, level.key)
	}
	return keys
}

// tomlSettings reads a TOML file.
func tomlSettings(text string) []keyedSetting {
	found := []keyedSetting{}
	table := []string{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		number := i + 1
		content := strings.TrimSpace(withoutComment(strings.TrimSpace(lines[i])))
		if strings.HasPrefix(content, "[") {
			table = tomlKeys(strings.Trim(content, "[] \t"))
			continue
		}
		name, value, isSetting := strings.Cut(content, "=")
		if !isSetting {
			continue
		}
		value, i = joinList(strings.TrimSpace(value), lines, i)
		if values, ok := valuesOf(value); ok {
			keys := append(append([]string{}, table...), tomlKeys(name)...)
			found = append(found, keyedSetting{keys: keys, values: values, line: number})
		}
	}
	return found
}

// tomlKeys splits a dotted name, in which a quoted part may hold dots:
// tls.options."a.b".
func tomlKeys(name string) []string {
	keys, start, quote := []string{}, 0, byte(0)
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '.':
			keys, start = append(keys, unquoted(name[start:i])), i+1
		}
	}
	return append(keys, unquoted(name[start:]))
}

// maxListLines is the most lines a list in brackets may take. Without a limit, a
// file of nothing but unclosed brackets would take very long to read.
const maxListLines = 200

// joinList puts a list in brackets that goes on over the next lines on one,
// without its comments. It gives the place of the last line used. One that is
// never closed is left as it is.
func joinList(value string, lines []string, at int) (string, int) {
	if !strings.HasPrefix(value, "[") || strings.HasSuffix(value, "]") {
		return value, at
	}
	joined := strings.Builder{}
	joined.WriteString(value)
	for next := at + 1; next < len(lines) && next <= at+maxListLines; next++ {
		part := strings.TrimSpace(withoutComment(strings.TrimSpace(lines[next])))
		joined.WriteString(" " + part)
		if strings.HasSuffix(part, "]") {
			return joined.String(), next
		}
	}
	return value, at
}

// valuesOf gives the value, or the values of a list in brackets. ok is false
// for what is not understood: a map, an anchor, text over several lines.
func valuesOf(value string) (values []string, ok bool) {
	inside, isList := strings.CutPrefix(value, "[")
	if !isList {
		if value == "" || strings.ContainsRune("{&*|>", rune(value[0])) && !strings.HasPrefix(value, "{{") {
			return nil, false
		}
		return []string{plainValue(value)}, true
	}
	inside, closed := strings.CutSuffix(inside, "]")
	if !closed {
		return nil, false
	}
	values = []string{}
	for _, item := range strings.Split(inside, ",") {
		if item = plainValue(item); item != "" {
			values = append(values, item)
		}
	}
	return values, true
}

// plainValue is a value without a comment after it, or its quotes.
func plainValue(text string) string { return unquoted(valueAlone(strings.TrimSpace(text))) }

// valueAlone takes off a comment after a value. One in quotes may hold " #".
func valueAlone(value string) string {
	if value != "" && (value[0] == '"' || value[0] == '\'') {
		if end := strings.IndexByte(value[1:], value[0]); end >= 0 {
			return value[:end+2]
		}
	}
	return strings.TrimSpace(withoutComment(value))
}

// unquoted takes the spaces and the quotes off a name or value.
func unquoted(text string) string { return strings.Trim(strings.TrimSpace(text), `"'`) }
