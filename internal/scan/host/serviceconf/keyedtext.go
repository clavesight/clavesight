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
// Not read: YAML's maps in braces ("{a: b}"), anchors and text over several
// lines, and TOML's tables in braces.

import "strings"

// keyedSetting is one setting: a value, or a list of them.
type keyedSetting struct {
	keys   []string // "tls", "options", "modern", "minVersion", as written
	values []string // without their quotes
	line   int      // where the setting starts, from 1
}

// keyLevel is a YAML key that holds others, and how far in it is written.
type keyLevel struct {
	indent int
	key    string
	line   int
}

// yamlSettings reads a YAML file. A list written with "-" is one setting, on
// the line of its key.
func yamlSettings(text string) []keyedSetting {
	found := []keyedSetting{}
	stack := []keyLevel{}
	list := -1 // the setting the last "- item" went to, by its place in found
	lines := strings.Split(text, "\n")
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
			key, _, _ := cutYAML(item)
			if key == "" {
				if len(stack) == 0 {
					continue
				}
				if list < 0 {
					list = len(found)
					found = append(found, keyedSetting{keys: keysOf(stack), line: stack[len(stack)-1].line})
				}
				found[list].values = append(found[list].values, plainValue(item))
				continue
			}
			// "- name: x" starts a map inside the list.
			content = strings.TrimLeft(item, " ")
			indent = len(line) - len(content)
		}
		key, value, isSetting := cutYAML(content)
		if !isSetting {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		list = -1
		if value == "" {
			stack = append(stack, keyLevel{indent: indent, key: key, line: number})
			continue
		}
		value, i = joinList(value, lines, i)
		if values, ok := valuesOf(value); ok {
			found = append(found, keyedSetting{keys: append(keysOf(stack), key), values: values, line: number})
		}
	}
	return found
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
