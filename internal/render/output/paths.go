package output

import (
	"regexp"
	"strings"
)

// The web page draws the path of a file or folder in monospace wherever it is: in a heading, a
// list, a sentence or a table. (Columns that hold nothing but paths and settings are drawn so
// as a whole, see codeColumns.) Paths come from the scan and from our own messages alike, and
// are known by their form:
//
//	/usr/lib64/libssl.so.3    ~/.ssh/config    C:\Program Files\Git\bin\ssh.exe    HKLM\SOFTWARE\...
//
// What is taken for a path wrongly, or missed, is drawn in the other type. Nothing else changes.
var (
	unixPath = `~?/[^\s/,;()"'<>“”](?:Application Support|[^\s,;()"'<>“”])*` // a Mac's folder with a space
	// A folder's name can have spaces in it on Windows, and is followed by a "\". The name of
	// the file ends at a space.
	windowsPath = `(?:[A-Za-z]:|HK(?:LM|CU|CR|U|EY_[A-Z_]+))\\(?:(?:Program Files \(x86\)|[^\s\\/:*?"<>|(),;](?:[^\\/:*?"<>|(),;]*[^\s\\/:*?"<>|(),;])?)\\)*(?:System Volume Information|[^\s\\/:*?"<>|(),;]*)`
	pathPattern = regexp.MustCompile(`(^|[\s(\["'“=])(` + windowsPath + `|` + unixPath + `)`)
	pathStart   = `<span class="path">`
	pathEnd     = `</span>`
	afterAPath  = ".:]"                              // the sentence's own punctuation
	nameNotPath = regexp.MustCompile(`^/[A-Za-z]+=`) // a certificate's name: "/C=GB/O=Example"
)

// markExact writes text for a web page, using escape for each piece, with every path in it
// drawn in monospace, and every exact name of an algorithm (names.go).
func markExact(text string, escape func(string) string) string {
	var out strings.Builder
	at := 0
	for _, match := range pathPattern.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[4], match[5]
		if nameNotPath.MatchString(text[start:end]) {
			continue
		}
		if path := strings.TrimRight(text[start:end], afterAPath); path != "" {
			end = start + len(path)
		}
		out.WriteString(markNames(text[at:start], escape))
		out.WriteString(pathStart + escape(text[start:end]) + pathEnd)
		at = end
	}
	out.WriteString(markNames(text[at:], escape))
	return out.String()
}
