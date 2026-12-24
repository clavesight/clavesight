package serviceconf

// YAML's other way of writing maps and lists, in brackets, which is also all there
// is to JSON:
//
//	tls_params: { ecdh_curves: [X25519MLKEM768, X25519], cipher_suites: [] }
//
// yamlSettings hands over what starts with a bracket, and gets the settings in it as
// if they had been written out below each other.

import "strings"

// maxFlowDepth is the deepest nesting read. Envoy's own files reach about 25.
const maxFlowDepth = 100

// flowReader reads one piece of text in brackets.
type flowReader struct {
	text   string
	at     int // the next byte
	line   int // the line it is on
	nextID *int
	found  []keyedSetting
}

// readFlow reads the brackets that start at a place in the text, on this line. keys
// and ids lead to it, as in keyedSetting. It gives the place after them, and the line
// that is on. ok is false if they are never closed, or not understood.
func readFlow(text string, at, line int, keys []string, ids []int, nextID *int) (found []keyedSetting, end, endLine int, ok bool) {
	r := &flowReader{text: text, at: at, line: line, nextID: nextID}
	ok = r.value(keys, ids, 0)
	return r.found, r.at, r.line, ok
}

// skip passes spaces, line ends and comments.
func (r *flowReader) skip() {
	for ; r.at < len(r.text); r.at++ {
		switch c := r.text[r.at]; {
		case c == '\n':
			r.line++
		case c == ' ' || c == '\t' || c == '\r':
		case c == '#' && (r.at == 0 || strings.ContainsRune(" \t\r\n", rune(r.text[r.at-1]))):
			for r.at+1 < len(r.text) && r.text[r.at+1] != '\n' {
				r.at++
			}
		default:
			return
		}
	}
}

// next gives the next byte that says something, 0 at the end of the text.
func (r *flowReader) next() byte {
	if r.skip(); r.at < len(r.text) {
		return r.text[r.at]
	}
	return 0
}

// value reads a map, a list or a single value.
func (r *flowReader) value(keys []string, ids []int, depth int) bool {
	if depth > maxFlowDepth {
		return false
	}
	line := r.line
	switch r.next() {
	case 0:
		return false
	case '{':
		r.at++
		return r.mapping(keys, ids, depth)
	case '[':
		r.at++
		return r.list(keys, ids, depth)
	}
	if line = r.line; len(keys) > 0 {
		text := r.scalar(false)
		r.add(keys, ids, line, []string{unquoted(text)}, text != "" && strings.ContainsRune("*&!", rune(text[0])))
	} else {
		r.scalar(false)
	}
	return true
}

// add keeps a setting.
func (r *flowReader) add(keys []string, ids []int, line int, values []string, unread bool) {
	s := keyedSetting{keys: append([]string{}, keys...), ids: append([]int{}, ids...), line: line, values: values}
	if unread {
		s.values, s.unread = nil, true
	}
	r.found = append(r.found, s)
}

// mapping reads a map after its "{".
func (r *flowReader) mapping(keys []string, ids []int, depth int) bool {
	*r.nextID++
	ids = append(ids[:len(ids):len(ids)], *r.nextID)
	for {
		switch r.next() {
		case 0:
			return false
		case '}':
			r.at++
			return true
		case ',':
			r.at++
			continue
		}
		start, line := r.at, r.line
		key := unquoted(r.scalar(true))
		inside := append(keys[:len(keys):len(keys)], key)
		if r.next() == ':' {
			r.at++
			switch r.next() {
			case ',', '}': // a key with nothing
			default:
				if !r.value(inside, ids, depth+1) {
					return false
				}
			}
		} else if r.at == start {
			return false // a bracket that does not belong here
		} else {
			r.add(inside, ids, line, nil, true) // a name alone, or an alias
		}
	}
}

// list reads a list after its "[". Its single values are one setting; the maps in it
// are read as if each were alone.
func (r *flowReader) list(keys []string, ids []int, depth int) bool {
	line, values, nested, unread := r.line, []string{}, false, false
	for {
		switch r.next() {
		case 0:
			return false
		case ']':
			r.at++
			if len(keys) > 0 && (len(values) > 0 || !nested) {
				r.add(keys, ids, line, values, unread)
			}
			return true
		case ',':
			r.at++
		case '{', '[':
			nested = true
			if !r.value(keys, ids, depth+1) {
				return false
			}
		default:
			start := r.at
			text := r.scalar(false)
			if r.at == start {
				return false
			}
			unread = unread || strings.HasPrefix(text, "*")
			values = append(values, unquoted(text))
		}
	}
}

// scalar reads a name or a single value, with its quotes. A name ends at its colon.
// In a value a colon counts for nothing, as in "http://x".
func (r *flowReader) scalar(isKey bool) string {
	start := r.at
	if quote := r.text[r.at]; quote == '"' || quote == '\'' {
		for r.at++; r.at < len(r.text); r.at++ {
			switch c := r.text[r.at]; {
			case c == '\n':
				r.line++
			case c == '\\' && quote == '"':
				r.at++
			case c == quote:
				r.at++
				return r.text[start:r.at]
			}
		}
		r.at = len(r.text)
		return r.text[start:]
	}
	for ; r.at < len(r.text); r.at++ {
		c := r.text[r.at]
		if strings.IndexByte(",{}[]\n", c) >= 0 || c == '#' && r.at > start && r.text[r.at-1] == ' ' {
			break
		}
		if isKey && c == ':' && (r.at+1 == len(r.text) || strings.IndexByte(" \t\r\n,{}[]\"", r.text[r.at+1]) >= 0) {
			break
		}
	}
	return strings.TrimSpace(r.text[start:r.at])
}
