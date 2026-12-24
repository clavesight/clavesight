package java

// Reading Java's "properties" files, which java.security is one of, the way
// Java does (java.util.Properties). Checked with Java 21 and 27:
//
//   - a line is "key=value", "key: value" or "key value", or a comment that
//     starts with "#" or "!";
//   - a "\" at the very end of a line carries it on to the next. With a space
//     after it, it does not: the setting ends there, and what was meant as the
//     rest of it is read as settings of its own;
//   - elsewhere a "\" is dropped and the character after it kept, except in
//     "\n", "\r", "\t", "\f" and "\u0041", which stand for one character.

import (
	"strconv"
	"strings"
)

// property is one setting of a properties file.
type property struct {
	key   string
	value string
}

// propertySpace is what Java takes for a space in these files.
const propertySpace = " \t\f"

// readProperties gives the settings of a properties file in their order.
func readProperties(text string) []property {
	found := []property{}
	for _, line := range propertyLines(text) {
		key, value := splitProperty(line)
		found = append(found, property{unescape(key), unescape(value)})
	}
	return found
}

// propertyLines splits a properties file into logical lines: comments and
// blank lines removed, and lines ending in "\" joined to the next.
func propertyLines(text string) []string {
	lines := []string{}
	current := ""
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimLeft(raw, propertySpace)
		// Only a line of its own can be a comment, not the rest of another.
		if current == "" && (line == "" || line[0] == '#' || line[0] == '!') {
			continue
		}
		// An odd number of "\" at the end means "continued on the next
		// line" ("\\" is an escaped backslash).
		trailing := len(line) - len(strings.TrimRight(line, `\`))
		if trailing%2 == 1 {
			current += line[:len(line)-1]
			continue
		}
		lines = append(lines, current+line)
		current = ""
	}
	if current != "" {
		lines = append(lines, current)
	}
	return lines
}

// splitProperty splits "key=value", "key: value" or "key value" at the first
// separator that has no "\" before it. Both are still escaped.
func splitProperty(line string) (key, value string) {
	end := 0
	for end < len(line) && !strings.ContainsRune("=:"+propertySpace, rune(line[end])) {
		if line[end] == '\\' {
			end++ // whatever follows is part of the key
		}
		end++
	}
	end = min(end, len(line))
	value = strings.TrimLeft(line[end:], propertySpace)
	if value != "" && (value[0] == '=' || value[0] == ':') {
		value = strings.TrimLeft(value[1:], propertySpace)
	}
	return line[:end], value
}

// unescape gives the text that a key or a value stands for. Java refuses to
// start with a "\u" that has no four digits after it, which is kept here.
func unescape(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	plain := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			plain.WriteByte(text[i])
			continue
		}
		i++
		switch text[i] {
		case 'n':
			plain.WriteByte('\n')
		case 'r':
			plain.WriteByte('\r')
		case 't':
			plain.WriteByte('\t')
		case 'f':
			plain.WriteByte('\f')
		case 'u':
			if i+5 <= len(text) {
				if code, err := strconv.ParseUint(text[i+1:i+5], 16, 16); err == nil {
					plain.WriteRune(rune(code))
					i += 4
					continue
				}
			}
			plain.WriteString(`\u`)
		default:
			plain.WriteByte(text[i])
		}
	}
	return plain.String()
}
