package serviceconf

// Java's properties files, as Spring Boot, Quarkus and Keycloak read them
// (java.util.Properties): a line that ends in "\" carries on in the next, the
// name ends at the first "=", ":" or space, and "\" makes the next character an
// ordinary one, so that a password may hold any of these.

import (
	"strconv"
	"strings"
)

// propertyLines gives the settings of a properties file, each with the lines
// that carry it on, without comments and empty lines.
func propertyLines(text string) []string {
	result := []string{}
	carried := false // the line before is carried on by this one
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !carried && (line == "" || line[0] == '#' || line[0] == '!') {
			continue
		}
		// An even number of "\" at the end is that many, halved, in the value.
		slashes := len(line) - len(strings.TrimRight(line, `\`))
		carries := slashes%2 == 1
		if carries {
			line = line[:len(line)-1]
		}
		if carried {
			result[len(result)-1] += line
		} else {
			result = append(result, line)
		}
		carried = carries
	}
	return result
}

// splitProperty splits a setting into its name and its value.
func splitProperty(line string) (key, value string) {
	end := 0
	for end < len(line) && !strings.ContainsRune("=: \t", rune(line[end])) {
		if line[end] == '\\' {
			end++
		}
		end++
	}
	end = min(end, len(line))
	// One "=" or ":" may stand between the two, with spaces around it.
	value = strings.TrimLeft(line[end:], " \t")
	if value != "" && (value[0] == '=' || value[0] == ':') {
		value = strings.TrimLeft(value[1:], " \t")
	}
	return unescapeProperty(line[:end]), unescapeProperty(value)
}

// unescapeProperty takes out the "\" of a name or value: "\t", "\n", "\r" and
// "\f" are those characters, "\u00e9" is the character of that number, and any
// other character stands for itself.
func unescapeProperty(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	var result strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			result.WriteByte(text[i])
			continue
		}
		i++
		switch text[i] {
		case 't':
			result.WriteByte('\t')
		case 'n':
			result.WriteByte('\n')
		case 'r':
			result.WriteByte('\r')
		case 'f':
			result.WriteByte('\f')
		case 'u':
			if i+5 <= len(text) {
				if n, err := strconv.ParseUint(text[i+1:i+5], 16, 16); err == nil {
					result.WriteRune(rune(n))
					i += 4
					continue
				}
			}
			result.WriteByte('u')
		default:
			result.WriteByte(text[i])
		}
	}
	return result.String()
}
