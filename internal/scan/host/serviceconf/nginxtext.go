package serviceconf

// How nginx's configuration is split into settings. A setting ends at ";", or
// at the "{" or "}" of a block, not at the end of its line: it may be written
// over several lines, and a line may hold several ("server { listen 443 ssl;
// ssl_protocols TLSv1.2; }"). A "#" starts a comment only where a word could
// start, and a word in quotes may hold anything.

import "strings"

// setting is one setting of a file, before it is known which block it is in.
type setting struct {
	word   string
	values []string
	number int // the line it starts on, from 1
	// table is the Lua table it is in, or lighttpd's block, nil outside any (luatext.go,
	// lighttpdtext.go).
	table *Block
	adds  bool // see Line.Adds
}

// nginxSettings splits the text of an nginx file. A setting that opens a block
// has "{" as its last value, and "}" stands alone, as in the other files whose
// blocks are in braces.
func nginxSettings(text string) []setting {
	settings := []setting{}
	var words []string
	line, start := 1, 1
	finish := func() {
		if len(words) > 0 {
			settings = append(settings, setting{word: strings.ToLower(words[0]), values: words[1:], number: start})
		}
		words = nil
	}
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			i += lengthTo(text[i:], '\n')
		case c == ';':
			finish()
			i++
		case c == '}':
			finish()
			settings = append(settings, setting{word: "}", number: line})
			i++
		case c == '{':
			lua := len(words) > 0 && strings.HasSuffix(words[0], "_by_lua_block")
			if len(words) == 0 {
				start = line
			}
			words = append(words, "{")
			finish()
			i++
			if lua { // a program, not settings; its "}" is read as any other
				skipped := luaLength(text[i:])
				line += strings.Count(text[i:i+skipped], "\n")
				i += skipped
			}
		default:
			if len(words) == 0 {
				start = line
			}
			word, length := nginxWord(text[i:])
			words = append(words, word)
			line += strings.Count(text[i:i+length], "\n")
			i += length
		}
	}
	finish()
	return settings
}

// lengthTo is how much of text comes before the byte given, all if it is not
// there.
func lengthTo(text string, end byte) int {
	if i := strings.IndexByte(text, end); i >= 0 {
		return i
	}
	return len(text)
}

// nginxWord reads the word text starts with, without its quotes, and says how
// much of the text it took. "\" makes the next character an ordinary one, and
// the braces of "${name}" do not open a block.
func nginxWord(text string) (word string, length int) {
	if quote := text[0]; quote == '"' || quote == '\'' {
		for i := 1; i < len(text); i++ {
			switch text[i] {
			case '\\':
				i++
			case quote:
				return text[1:i], i + 1
			}
		}
		return text[1:], len(text) // never closed: nginx would not start
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '$':
			if strings.HasPrefix(text[i:], "${") {
				i += lengthTo(text[i:], '}')
			}
		case ' ', '\t', '\r', '\n', ';', '{':
			return text[:i], i
		}
	}
	return text, len(text)
}

// luaLength is how much of text comes before the "}" that ends a Lua block.
// Braces in Lua's own strings and comments do not count. Its long strings
// ("[[...]]") are not known, so an odd brace in one ends the block early or
// late.
func luaLength(text string) int {
	depth := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i
			}
			depth--
		case '-':
			if strings.HasPrefix(text[i:], "--") {
				i += lengthTo(text[i:], '\n')
			}
		case '"', '\'':
			quote := text[i]
			for i++; i < len(text) && text[i] != quote && text[i] != '\n'; i++ {
				if text[i] == '\\' {
					i++
				}
			}
		}
	}
	return len(text)
}
