package sysconfig

import "strings"

// SSHWords splits the value of an ssh_config or sshd_config line into words, as
// OpenSSH does (argv_split in its misc.c): a word can have quotes of either kind around
// it or in it, "\ " is a space outside them, and a word that starts with "#" starts a
// comment. A backslash before anything else is kept, as in a Windows path.
//
// Tried 2026-12-24 with "sshd -T" of 10.2 (Ubuntu 26.04) and AlmaLinux 10's.
func SSHWords(text string) []string {
	words := []string{}
	word, started, quote := strings.Builder{}, false, byte(0)
	end := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && i+1 < len(text) && (strings.IndexByte(`"'\`, text[i+1]) >= 0 || quote == 0 && text[i+1] == ' '):
			i++
			word.WriteByte(text[i])
			started = true
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			word.WriteByte(c)
		case c == '"' || c == '\'':
			quote, started = c, true
		case c == ' ' || c == '\t' || c == '\r':
			end()
		case c == '#' && !started:
			return words
		default:
			word.WriteByte(c)
			started = true
		}
	}
	end()
	return words
}

// sshList writes words as one value, which SSHWords splits into the same words. Only
// those that need quotes get them.
func sshList(words []string) string {
	written := make([]string, len(words))
	for i, word := range words {
		// One that ends in a backslash would take the space after it as its own.
		if again := SSHWords(word); len(again) != 1 || again[0] != word || strings.HasSuffix(word, `\`) {
			word = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "'", `\'`).Replace(word) + `"`
		}
		written[i] = word
	}
	return strings.Join(written, " ")
}

// namesFiles says whether a setting's value is a list of file names, which may have
// quotes and are split by SSHWords.
func namesFiles(keyword string) bool {
	switch strings.ToLower(keyword) {
	case "include", "authorizedkeysfile", "globalknownhostsfile":
		return true
	}
	return false
}
