package sysconfig

// What systemd started a program with, as its unit says it. It is for a program that has
// written over its own command line.

import (
	"path"
	"regexp"
	"strings"
)

// systemUnit finds the unit in the control group of a process: "0::/system.slice/x.service",
// or in a slice of its own for one made from a template ("/system.slice/system-x.slice/
// x@one.service"). A user's own units, whose files are elsewhere, are under "/user.slice".
var systemUnit = regexp.MustCompile(`(?m):/system\.slice/(?:[^/\n]+\.slice/)*([^/\n]+)\.service(?:/|$)`)

// UnitCommand gives the command of the unit that a process belongs to, from its control
// group, and the folder it starts in: none if there is no such unit, or it is not known.
// root is "/" except in tests.
//
// A word with a variable in it is left out. Its value is in a file or a line that can hold
// passwords, which is not read.
func UnitCommand(root, group string) (command []string, folder string) {
	match := systemUnit.FindStringSubmatch(group)
	if match == nil {
		return nil, ""
	}
	text, err := unitText(root, match[1]+".service")
	if err != nil {
		return nil, ""
	}
	_, instance, _ := strings.Cut(match[1], "@")
	folder = "/"
	line := ""
	for one := range strings.Lines(strings.ReplaceAll(text, "\\\n", " ")) {
		key, value, _ := strings.Cut(strings.TrimSpace(one), "=")
		switch value = strings.TrimSpace(value); strings.TrimSpace(key) {
		case "ExecStart":
			line = value // a later one takes its place, after an empty one that clears it
		case "WorkingDirectory":
			if value = strings.TrimPrefix(value, "-"); path.IsAbs(value) {
				folder = path.Clean(value)
			}
		}
	}
	for i, word := range unitWords(strings.TrimLeft(line, "-@:+!|")) {
		if strings.Contains(word, "$") {
			if i < 2 {
				return nil, "" // the program or its settings file, and so the rest means nothing
			}
			continue
		}
		command = append(command, strings.NewReplacer("%%", "%", "%i", instance, "%I", instance).Replace(word))
	}
	return command, folder
}

// unitWords splits a line at its spaces, but for those in quotes.
func unitWords(line string) []string {
	words, word, quote, within := []string{}, strings.Builder{}, rune(0), false
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, within = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if within {
				words = append(words, word.String())
				word.Reset()
			}
			within = false
		default:
			word.WriteRune(r)
			within = true
		}
	}
	if within {
		words = append(words, word.String())
	}
	return words
}
