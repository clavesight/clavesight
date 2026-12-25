package serviceconf

import "strings"

// lighttpdSettings splits lighttpd's configuration into settings. It has its
// own reader because a value can be a list over several lines, and because
// names of files are put together from variables:
//
//	var.conf_dir = "/etc/lighttpd"
//	include conf_dir + "/modules.conf"
//	ssl.openssl.ssl-conf-cmd = ("Groups" => "P-256",
//	                            "MinProtocol" => "TLSv1.2")
//
// The values are the texts in the order written, without the signs between
// them: the last setting above has "Groups", "P-256", "MinProtocol" and
// "TLSv1.2". A condition (`$SERVER["socket"] == ":443" {`) is a setting too,
// and gives its name and values to the block of the settings inside its braces.
// vars holds the variables, from one file to the next.
func lighttpdSettings(text string, vars map[string]string) []setting {
	settings := []setting{}
	var current *setting
	number, depth, join := 1, 0, false
	var block *Block
	end := func() {
		if current != nil {
			if name, is := strings.CutPrefix(current.word, "var."); is && len(current.values) == 1 {
				vars[name] = current.values[0]
			}
			settings = append(settings, *current)
		}
		current, depth, join = nil, 0, false
	}
	add := func(value string) {
		switch {
		case current == nil:
		case join && len(current.values) > 0:
			current.values[len(current.values)-1] += value
		default:
			current.values = append(current.values, value)
		}
		join = false
	}
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '\n':
			// Inside brackets, and after a "+", the setting goes on.
			if depth == 0 && !join {
				end()
			}
			number++
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			close := strings.IndexByte(text[i+1:], c)
			if close < 0 {
				end()
				return settings // a text that never ends: not a file it would start with
			}
			value := text[i+1 : i+1+close]
			add(value)
			number += strings.Count(value, "\n")
			i += close + 2
		case c == '{':
			opened := &Block{Parent: block}
			if current != nil {
				opened.Name, opened.Args = current.word, current.values
			}
			end()
			block = opened
			i++
		case c == '}':
			end()
			block = parentOrSame(block)
			i++
		case c == '(':
			depth++
			i++
		case c == ')':
			depth = max(depth-1, 0)
			i++
		case c == '+' && !strings.HasPrefix(text[i:], "+="):
			join = true
			i++
		case lighttpdSign(c):
			if c == '+' && current != nil && len(current.values) == 0 { // the "+=" of a setting
				current.adds = true
			}
			i++
		default:
			start := i
			for i < len(text) && !lighttpdSign(text[i]) && !strings.ContainsRune("\n#\"'{}()+", rune(text[i])) {
				i++
				// The name in `$SERVER["socket"]` is part of the word.
				if text[i-1] == '[' {
					if close := strings.IndexAny(text[i:], "]\n"); close >= 0 && text[i+close] == ']' {
						i += close + 1
					}
				}
			}
			word := text[start:i]
			if current == nil {
				if word == "else" { // it stands before the next condition
					continue
				}
				current = &setting{word: strings.ToLower(word), number: number, table: block}
				continue
			}
			if value, known := vars[strings.ToLower(strings.TrimPrefix(word, "var."))]; known {
				word = value
			}
			add(word)
		}
	}
	end()
	return settings
}

// lighttpdSign says whether a character only separates: spaces, and the signs
// of "=", "+=", "=>", "==", "!=", "=~" and lists.
func lighttpdSign(c byte) bool { return strings.IndexByte(" \t\r=>,!~", c) >= 0 || c == '+' }
