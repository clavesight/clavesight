package serviceconf

// Reading a settings file written as an Erlang term, such as RabbitMQ's advanced.config:
// tuples "{name, value}", lists "[...]", names, numbers, strings and comments ("%").

import (
	"strings"
)

// The kinds of term that are told apart.
const (
	erlangWord  = iota // a name or a number
	erlangText         // a string, or a binary (<<"...">>)
	erlangTuple        // {a, b}
	erlangList         // [a, b]
	erlangMap          // #{a => b}: its keys and values one after another
)

// erlangTerm is one term of the file.
type erlangTerm struct {
	kind  int
	text  string // of a word or a string
	items []erlangTerm
	line  int
}

// setting gives the value of "{name, value}" in a list. there is false if there is none.
func (t erlangTerm) setting(name string) (value erlangTerm, there bool) {
	for _, item := range t.items {
		if t.kind == erlangList && item.kind == erlangTuple && len(item.items) == 2 && item.items[0].kind == erlangWord && item.items[0].text == name {
			return item.items[1], true
		}
	}
	return erlangTerm{}, false
}

// address is the text of a term, or of an IP address written as a tuple, {127,0,0,1}.
func (t erlangTerm) address() string {
	if t.kind != erlangTuple {
		return t.text
	}
	parts := []string{}
	for _, item := range t.items {
		parts = append(parts, item.text)
	}
	if len(parts) == 4 {
		return strings.Join(parts, ".")
	}
	return "" // IPv6 as a tuple of eight numbers: not known to be used
}

// parseErlang reads the first term of a file.
func parseErlang(text string) (term erlangTerm, ok bool) {
	r := &erlangReader{text: text, line: 1}
	term = r.term(0)
	return term, !r.failed
}

// maxErlangDepth is how deep terms in terms are followed. A real file has about eight.
const maxErlangDepth = 50

type erlangReader struct {
	text   string // what is left
	line   int
	failed bool
}

// skip passes over the first n bytes.
func (r *erlangReader) skip(n int) {
	r.line += strings.Count(r.text[:n], "\n")
	r.text = r.text[n:]
}

// space passes over spaces and comments.
func (r *erlangReader) space() {
	for r.text != "" {
		switch {
		case strings.ContainsRune(" \t\r\n", rune(r.text[0])):
			r.skip(1)
		case r.text[0] == '%':
			end := strings.IndexByte(r.text, '\n')
			if end < 0 {
				end = len(r.text)
			}
			r.skip(end)
		default:
			return
		}
	}
}

// take passes over a sign if it comes next.
func (r *erlangReader) take(sign string) bool {
	r.space()
	if !strings.HasPrefix(r.text, sign) {
		return false
	}
	r.skip(len(sign))
	return true
}

func (r *erlangReader) fail() erlangTerm {
	r.failed = true
	return erlangTerm{}
}

// term reads one term.
func (r *erlangReader) term(depth int) erlangTerm {
	r.space()
	if depth > maxErlangDepth || r.text == "" {
		return r.fail()
	}
	line := r.line
	switch {
	case r.take("{"):
		return erlangTerm{kind: erlangTuple, items: r.items("}", depth), line: line}
	case r.take("["):
		return erlangTerm{kind: erlangList, items: r.items("]", depth), line: line}
	case r.take("#{"):
		return erlangTerm{kind: erlangMap, items: r.items("}", depth), line: line}
	case r.take("<<"):
		if r.take(">>") {
			return erlangTerm{kind: erlangText, line: line}
		}
		term := r.term(depth + 1)
		if term.kind != erlangText || !r.take(">>") {
			return r.fail()
		}
		return term
	case r.text[0] == '"':
		text := ""
		for strings.HasPrefix(r.text, `"`) { // "a" "b" is "ab"
			text += r.quoted('"')
			r.space()
		}
		return erlangTerm{kind: erlangText, text: text, line: line}
	case r.text[0] == '\'':
		return erlangTerm{kind: erlangWord, text: r.quoted('\''), line: line}
	}
	end := 0
	for end < len(r.text) && isErlangWord(r.text[end]) {
		// A full stop ends the file, unless a digit follows (1.5).
		if r.text[end] == '.' && (end+1 == len(r.text) || r.text[end+1] < '0' || r.text[end+1] > '9') {
			break
		}
		end++
	}
	if end == 0 {
		return r.fail()
	}
	word := r.text[:end]
	r.skip(end)
	return erlangTerm{kind: erlangWord, text: word, line: line}
}

// isErlangWord says whether a byte can be in a name or a number (16#ff, -1, 1.5).
func isErlangWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_@#.-+", c) >= 0
}

// items reads terms up to the closing sign.
func (r *erlangReader) items(closing string, depth int) (items []erlangTerm) {
	if r.take(closing) {
		return nil
	}
	for !r.failed {
		items = append(items, r.term(depth+1))
		if r.take(closing) {
			return items
		}
		if !r.take(",") && !r.take("=>") {
			r.fail()
		}
	}
	return nil
}

// quoted reads a string or a name in quotes. Of the escapes, only those of the quote and the
// backslash matter in a path.
func (r *erlangReader) quoted(quote byte) string {
	var text strings.Builder
	for i := 1; i < len(r.text); i++ {
		switch c := r.text[i]; {
		case c == quote:
			r.skip(i + 1)
			return text.String()
		case c == '\\' && i+1 < len(r.text):
			i++
			text.WriteByte(r.text[i])
		default:
			text.WriteByte(c)
		}
	}
	// No end: nothing after it can be read, and leaving it would have it read again for ever.
	r.skip(len(r.text))
	r.fail()
	return ""
}
