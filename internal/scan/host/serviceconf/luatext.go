package serviceconf

import "strings"

// luaSettings splits a configuration written in Lua (Prosody's) into settings.
// Such a file is a program, but is written as a list of settings, most of them
// tables:
//
//	ssl = { certificate = "certs/a.crt"; curveslist = { "X25519", "P-256" } }
//	VirtualHost "a.example"
//
// gives "certificate" and "curveslist", both in the table "ssl", then
// "virtualhost". A name set to true in a table is a value of that table
// (`options = { no_tlsv1_3 = true }` is the same to Prosody as
// `options = { "no_tlsv1_3" }`). Nothing is run: a value that has to be worked
// out, such as a variable, is given as a "$" and its first name, as variables
// are written in the other files.
func luaSettings(text string) []setting {
	r := &luaReader{text: text, line: 1}
	r.next()
	for r.kind != luaEnd {
		if r.isSign(".") || r.isSign(":") { // what follows is part of the name before
			r.next()
			r.next()
			continue
		}
		if r.kind != luaName {
			r.next()
			continue
		}
		name, line := r.value, r.line
		r.next()
		switch {
		case r.isSign("="):
			r.next()
			r.readValue(name, nil, line, 0)
		case r.kind == luaString: // Include "conf.d/*.cfg.lua"
			r.add(name, nil, line, r.value)
		case r.isSign("("): // the same as Include("...")
			if r.next(); r.kind == luaString {
				r.add(name, nil, line, r.value)
			}
		}
	}
	return r.found
}

// The kinds of word in a Lua file.
const (
	luaEnd    = iota
	luaName   // a name, true, false or nil
	luaString // a text or a number
	luaSign
)

// maxLuaDepth is the deepest table followed.
const maxLuaDepth = 16

// luaReader goes through a Lua file word by word. kind, value and line are those
// of the word it is at.
type luaReader struct {
	text  string
	at    int // where the next word starts
	kind  int
	value string
	line  int
	lines int // how many line ends are in the word it is at
	found []setting
}

func (r *luaReader) isSign(sign string) bool { return r.kind == luaSign && r.value == sign }

func (r *luaReader) add(name string, table *Block, line int, values ...string) {
	if name == "" { // [""] = value
		return
	}
	r.found = append(r.found, setting{word: strings.ToLower(name), table: table, values: values, number: line})
}

// readValue reads what a name is set to, and adds it. It stops at the word after
// the value. isTrue says whether that was the word true.
func (r *luaReader) readValue(name string, table *Block, line, depth int) (isTrue bool) {
	switch {
	case r.isSign("{"):
		r.next()
		list, named := r.readTable(&Block{Name: strings.ToLower(name), Parent: table}, depth+1)
		if len(list) > 0 || !named {
			r.add(name, table, line, list...)
		}
		return false
	case r.kind == luaString:
		value := r.value
		if r.next(); r.isSign("..") {
			value = "$" // put together from several
		}
		r.add(name, table, line, value)
	case r.kind == luaName:
		value := r.value
		r.next()
		if value == "true" || value == "false" {
			r.add(name, table, line, value)
			return value == "true"
		}
		if value != "nil" { // nil is as if it was not set
			r.add(name, table, line, "$"+value)
		}
	}
	return false
}

// readTable reads a table up to its end, and adds the settings in it. list are
// its values that have no name, and the names set to true; named says whether
// there was any other.
func (r *luaReader) readTable(table *Block, depth int) (list []string, named bool) {
	for r.kind != luaEnd && !r.isSign("}") {
		switch {
		case r.isSign("["): // ["name"] = value
			if r.next(); r.kind != luaString {
				break
			}
			key, line := r.value, r.line
			r.next()
			if r.next(); r.isSign("=") {
				r.next()
				if r.field(key, table, line, depth) {
					list = append(list, key)
				}
				named = true
			}
		case r.kind == luaName:
			key, line := r.value, r.line
			if r.next(); r.isSign("=") {
				r.next()
				if r.field(key, table, line, depth) {
					list = append(list, key)
				}
				named = true
			} else {
				list = append(list, "$"+key)
			}
		case r.kind == luaString:
			value := r.value
			if r.next(); r.isSign("..") {
				value = "$"
			}
			list = append(list, value)
		}
		r.skipRest()
	}
	r.next()
	return list, named
}

// field reads the value of a name in a table.
func (r *luaReader) field(key string, table *Block, line, depth int) (isTrue bool) {
	if depth >= maxLuaDepth {
		return false // skipRest goes past it
	}
	return r.readValue(key, table, line, depth)
}

// skipRest goes on to the next entry of a table, past what is left of a value
// that is not understood, or to the table's end.
func (r *luaReader) skipRest() {
	for depth := 0; r.kind != luaEnd; r.next() {
		switch {
		case r.isSign("{") || r.isSign("("):
			depth++
		case depth > 0 && (r.isSign("}") || r.isSign(")")):
			depth--
		case depth > 0:
		case r.isSign("}"):
			return
		case r.isSign(",") || r.isSign(";"):
			r.next()
			return
		}
	}
}

// next goes on to the next word, past spaces and comments.
func (r *luaReader) next() {
	r.line += r.lines
	r.lines = 0
	for r.at < len(r.text) {
		rest := r.text[r.at:]
		switch c := rest[0]; {
		case c == '\n':
			r.line++
			r.at++
		case c == ' ' || c == '\t' || c == '\r':
			r.at++
		case strings.HasPrefix(rest, "--"):
			if _, length, long := longText(rest[2:]); long {
				r.line += strings.Count(rest[:2+length], "\n")
				r.at += 2 + length
				continue
			}
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			r.at += end
		case c == '"' || c == '\'':
			r.quoted(rest)
			return
		case isLuaWord(c):
			end := 1
			for end < len(rest) && (isLuaWord(rest[end]) || (rest[end] == '.' && isDigit(c) && !strings.HasPrefix(rest[end:], ".."))) {
				end++
			}
			r.set(luaName, rest[:end], end)
			if isDigit(c) {
				r.kind = luaString
			}
			return
		default:
			if value, length, long := longText(rest); long {
				r.set(luaString, value, length)
				return
			}
			if strings.HasPrefix(rest, "..") {
				r.set(luaSign, "..", 2)
				return
			}
			r.set(luaSign, rest[:1], 1)
			return
		}
	}
	r.kind, r.value = luaEnd, ""
}

// set makes the next word the one it is at. length is how much of the text it takes.
func (r *luaReader) set(kind int, value string, length int) {
	r.kind, r.value = kind, value
	r.lines = strings.Count(r.text[r.at:r.at+length], "\n")
	r.at += length
}

// quoted reads a text in quotes. "\" keeps the character after it from ending the
// text; nothing else about it matters for a file name or an algorithm.
func (r *luaReader) quoted(rest string) {
	value := strings.Builder{}
	for i := 1; i < len(rest); i++ {
		switch {
		case rest[i] == rest[0]:
			r.set(luaString, value.String(), i+1)
			return
		case rest[i] == '\\' && i+1 < len(rest):
			i++
		}
		value.WriteByte(rest[i])
	}
	r.set(luaEnd, "", len(rest)) // it never ends: not a file Prosody would start with
}

// longText reads a text in long brackets, "[[...]]" or "[==[...]==]", at the
// start of rest.
func longText(rest string) (value string, length int, is bool) {
	if !strings.HasPrefix(rest, "[") {
		return "", 0, false
	}
	level := len(rest[1:]) - len(strings.TrimLeft(rest[1:], "="))
	open := 2 + level
	if len(rest) < open || rest[open-1] != '[' {
		return "", 0, false
	}
	end := strings.Index(rest[open:], "]"+rest[1:1+level]+"]")
	if end < 0 {
		return rest[open:], len(rest), true
	}
	return rest[open : open+end], open + end + open, true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isLuaWord(c byte) bool {
	return c == '_' || isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
