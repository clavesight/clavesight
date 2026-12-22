package output

import "io"

// Terminal wraps a writer for text that a person reads in a terminal and
// that is not one of the reports: summary lines, progress, warnings and
// errors. Any of these can quote a machine that was scanned (a name, a
// reply in an error), so control characters are replaced, as in the text
// report, and characters that reorder the text are named (see printable). Line breaks are kept.
//
// Each write is cleaned on its own, so a character must not be split
// between two writes; fmt's functions write a whole message at once.
func Terminal(w io.Writer) io.Writer { return terminal{w} }

type terminal struct{ w io.Writer }

// Write cleans p and writes it. It reports len(p) written, as the caller
// counts its own bytes, not the cleaned ones.
func (t terminal) Write(p []byte) (int, error) {
	if _, err := io.WriteString(t.w, printable(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
