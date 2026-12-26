package servicesettings

// Postfix's TLS policy tables ("smtp_tls_policy_maps"), which give single destinations
// a level and TLS versions of their own:
//
//	example.com     encrypt protocols=TLSv1.3
//	.example.net    none
//
// Tried 2026-12-25 with 3.8.5:
//
//   - a destination's level replaces the general one, even where that is "none" or not set;
//   - its "protocols" replace both settings of main.cf; without them the setting for its
//     level counts ("smtp_tls_mandatory_protocols" for "encrypt");
//   - its "ciphers" replace the grade for its level, and its "exclude" everything that
//     main.cf leaves out, of either level (tried 2026-12-26 with 3.10.13);
//   - a line can go on in the next, and commas separate words as spaces do.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// postfixPolicy is what a table says for one destination.
type postfixPolicy struct {
	level string // "encrypt"
	// Its own TLS versions, grade of cipher suites and suites left out, each nil if it has
	// none.
	protocols, ciphers, exclude *servicereport.Setting
}

// ownSuites says whether it changes which cipher suites are used.
func (p postfixPolicy) ownSuites() bool { return p.ciphers != nil || p.exclude != nil }

// maxPostfixTable is the largest table read. A table is a file that a person wrote.
const maxPostfixTable = 4 << 20

// postfixTables are the kinds of table whose text is in the file named. Most are used
// from a database made of it ("tls_policy.db"), which is taken to be up to date.
var postfixTables = []string{"hash", "btree", "lmdb", "cdb", "dbm", "sdbm", "texthash", "regexp", "pcre"}

// postfixPolicies reads the tables that a setting names.
func postfixPolicies(root string, maps servicereport.Setting) []postfixPolicy {
	found := []postfixPolicy{}
	add := func(file string, line int, words []string) {
		if len(words) == 0 {
			return
		}
		policy := postfixPolicy{level: strings.ToLower(words[0])}
		for _, word := range words[1:] {
			name, value, _ := strings.Cut(word, "=")
			own := &servicereport.Setting{File: file, Line: line, Name: strings.ToLower(name), Value: value}
			switch own.Name {
			case servicereport.PostfixPolicyProtocols:
				policy.protocols = own
			case servicereport.PostfixPolicyCiphers:
				policy.ciphers = own
			case servicereport.PostfixPolicyExclude:
				policy.exclude = own
			}
		}
		found = append(found, policy)
	}
	rest := strings.TrimSpace(maps.Value)
	for rest != "" {
		if inline, is := strings.CutPrefix(rest, "inline:{"); is {
			entries, after := postfixInline(inline)
			for _, entry := range entries {
				_, value, _ := strings.Cut(entry, "=")
				add(maps.File, maps.Line, postfixPolicyWords(value))
			}
			rest = strings.TrimLeft(after, " ,")
			continue
		}
		table, after, _ := strings.Cut(strings.ReplaceAll(rest, ",", " "), " ")
		rest = strings.TrimSpace(after)
		kind, file, _ := strings.Cut(strings.TrimPrefix(table, "proxy:"), ":")
		if !slices.Contains(postfixTables, kind) || !strings.HasPrefix(file, "/") {
			continue // a database elsewhere, or worked out for each message
		}
		data, err := rootfs.ReadFile(root, file, maxPostfixTable)
		if err != nil {
			continue
		}
		words, start := []string{}, 0
		finish := func() {
			if len(words) > 1 {
				add(file, start, words[1:]) // after the destination
			}
			words = nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || trimmed[0] == '#' {
				continue
			}
			if line[0] != ' ' && line[0] != '\t' {
				finish()
				start = i + 1
			}
			words = append(words, postfixPolicyWords(trimmed)...)
		}
		finish()
	}
	return found
}

func postfixPolicyWords(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
}

// postfixInline splits a table written in the setting itself, from after "inline:{":
// "{ {example.com = encrypt protocols=TLSv1.3}, example.net=none }". rest is what follows it.
func postfixInline(text string) (entries []string, rest string) {
	depth, start := 0, -1
	for i, r := range text {
		switch {
		case r == '{':
			if depth++; depth == 1 {
				start = i + 1
			}
		case r == '}' && depth > 0:
			if depth--; depth == 0 {
				entries, start = append(entries, text[start:i]), -1
			}
		case depth == 0 && (r == '}' || r == ' ' || r == ','):
			if start >= 0 {
				entries, start = append(entries, text[start:i]), -1
			}
			if r == '}' {
				return entries, text[i+1:]
			}
		case depth == 0 && start < 0:
			start = i
		}
	}
	return entries, "" // it is not closed
}

// postfixName is another setting's name in a value: "$name", "${name}" or "$(name)".
var postfixName = regexp.MustCompile(`\$(?:([A-Za-z0-9_]+)|\{([A-Za-z0-9_]+)\}|\(([A-Za-z0-9_]+)\))`)

// expand puts the values of other settings in the place of their names. A value with a
// name that is not set stays as written: Postfix's own value for it is not known.
func (e effective) expand() {
	const deepest = 10 // of a name in the value of a name
	for name, setting := range e {
		value, known := setting.Value, true
		for range deepest {
			if !known || !strings.Contains(value, "$") {
				break
			}
			size := len(value)
			value = postfixName.ReplaceAllStringFunc(value, func(word string) string {
				other, set := e[strings.ToLower(strings.Trim(word, "${}()"))]
				size += len(other.Value)
				if known = known && set && size <= maxPostfixValue; !known {
					return ""
				}
				return other.Value
			})
		}
		if known && !strings.Contains(value, "$") {
			setting.Value = value
			e[name] = setting
		}
	}
}

// maxPostfixValue ends names that grow with every step ("a = $a $a").
const maxPostfixValue = 1 << 16
