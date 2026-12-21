package output

// The plain text report keeps to lineWidth characters, so that it can be
// read in a terminal. Two things do that: wideTable lays out a table that is
// too wide to line up in columns, and wrapLines wraps every other long line.
// Neither ever cuts a word, so a long path can still be copied; such a line
// is wider than the rest.
//
// Scripts should read the JSON report, not this layout.

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// lineWidth is the width of the plain text report: a little over 100, so that
// a report's first lines fit. It is fixed, rather than the terminal's, so that
// a saved or piped report is the same wherever it is made. Tests of what a
// report says set it high enough that nothing wraps.
var lineWidth = 105

const (
	// shortColumn is the widest column that may join the first on a wide
	// table's main line. Answers and protocol names fit; reasons, lists of
	// programs and paths do not.
	shortColumn = 20

	// firstColumn is how wide the first column, the names, may grow on the
	// main line before it wraps.
	firstColumn = 50

	// leastLast is the narrowest a wrapped last column may be.
	leastLast = 30

	columnGap    = 2
	detailIndent = 4
)

// keyValue matches "Label:   " at the start of a line, so that the lines
// wrapped from it line up under the value.
var keyValue = regexp.MustCompile(`^[^\s:][^:]{0,30}: +`)

// wrapLines wraps each line that is wider than lineWidth.
func wrapLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if width(line) <= lineWidth {
			continue
		}
		rest := strings.TrimLeft(line, " ")
		indent := len(line) - len(rest)
		switch {
		case strings.HasPrefix(rest, "* "):
			indent += 2
		case keyValue.MatchString(rest):
			indent += width(keyValue.FindString(rest))
		}
		lines[i] = strings.Join(wrap(line, strings.Repeat(" ", min(indent, lineWidth/2))), "\n")
	}
	return strings.Join(lines, "\n")
}

// wrap breaks a line at spaces into lines of at most lineWidth, the second
// and later ones starting with hang. Spacing inside a line is kept, and so is
// the indent of the first. A word too long to fit has a line to itself.
func wrap(line, hang string) []string {
	out := []string{}
	for width(line) > lineWidth {
		// Where the words start: the indent is never a place to break.
		start := len(line) - len(strings.TrimLeft(line, " "))
		if len(out) > 0 {
			start = len(hang)
		}
		at, column := -1, 0
		for i, r := range line {
			if r == ' ' && i > start {
				if column > lineWidth && at >= 0 {
					break
				}
				at = i
				if column > lineWidth {
					break // the first word alone is too long
				}
			}
			column++
		}
		if at < 0 {
			break
		}
		tail := strings.TrimLeft(line[at:], " ")
		if tail == "" {
			break
		}
		out = append(out, strings.TrimRight(line[:at], " "))
		line = hang + tail
	}
	return append(out, line)
}

func width(text string) int { return utf8.RuneCountInString(text) }

// pad fills text with spaces to the given width.
func pad(text string, to int) string {
	return text + strings.Repeat(" ", max(0, to-width(text)))
}

// columnWidths gives the width of the widest cell in each column.
func columnWidths(rows [][]string) []int {
	widths := []int{}
	for _, row := range rows {
		for i, cell := range row {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], width(cell))
		}
	}
	return widths
}

// fits says whether rows of these column widths can be lined up as they are.
func fits(indent int, widths []int) bool {
	total := indent - columnGap
	for _, w := range widths {
		total += w + columnGap
	}
	return total <= lineWidth
}

// wideTable writes a table that does not fit, its cells already made safe to
// print. headed says that the first row names the columns. brief, if not nil,
// picks rows that need no more than their main line.
//
// Where only the last column is too wide, the columns stay and it wraps.
// Otherwise each row has a main line, of the first column and the short ones,
// with the other cells underneath, each labelled with its column's name.
func wideTable(text *document, indent int, rows [][]string, headed bool, brief func(row []string) bool) {
	widths := columnWidths(rows)
	last := len(widths) - 1
	before := indent
	for _, w := range widths[:last] {
		before += w + columnGap
	}
	if last > 0 && before+leastLast <= lineWidth {
		wrapLastColumn(text, indent, rows, widths, before)
		return
	}
	records(text, indent, rows, headed, brief)
}

// fixSeparator is what comes between a reason and its advice, as the
// settings' reasons are written ("... switches TLS 1.3 off. To fix: ...").
// The reason is drawn with the advice on a line of its own.
const fixSeparator = ". To fix: "

// wrapFix is wrap, with the advice ("To fix: ...") starting a new line under
// the reason's words.
func wrapFix(line, hang string) []string {
	before, fix, found := strings.Cut(line, fixSeparator)
	if !found {
		return wrap(line, hang)
	}
	return append(wrap(before+".", hang), wrap(hang+"To fix: "+fix, hang)...)
}

// wrapLastColumn lines up the columns and wraps the last one under itself.
func wrapLastColumn(text *document, indent int, rows [][]string, widths []int, before int) {
	for _, row := range rows {
		line := strings.Repeat(" ", indent)
		for i, cell := range row {
			if i < len(widths)-1 {
				cell = pad(cell, widths[i]+columnGap)
			}
			line += cell
		}
		for _, wrapped := range wrap(strings.TrimRight(line, " "), strings.Repeat(" ", before)) {
			text.WriteString(wrapped + "\n")
		}
	}
}

// records writes each row as a main line with the rest of it underneath.
func records(text *document, indent int, rows [][]string, headed bool, brief func(row []string) bool) {
	names := []string{}
	if headed {
		names, rows = rows[0], rows[1:]
	}
	// A verdict can carry a long list of reasons: the main line has the
	// verdict, and the reasons go underneath.
	verdictAt := -1
	for i, name := range names {
		if name == verdictColumn {
			verdictAt = i
		}
	}
	more := make([]string, len(rows))
	short := make([][]string, len(rows))
	for r, row := range rows {
		short[r] = append([]string{}, row...)
		if verdictAt >= 0 && verdictAt < len(row) {
			short[r][verdictAt], more[r] = splitVerdict(row[verdictAt])
		}
	}

	// Which columns go on the main line.
	widest, widestFirst := shortColumn, firstColumn
	if text.widestShort > 0 {
		widest = text.widestShort
	}
	if text.widestFirst > 0 {
		widestFirst = text.widestFirst
	}
	measured := short
	if headed {
		measured = append([][]string{names}, short...)
	}
	widths := columnWidths(measured)
	main := []int{0}
	widths[0] = min(widths[0], widestFirst)
	used := indent + widths[0]
	for i := 1; i < len(widths); i++ {
		if widths[i] <= widest && used+columnGap+widths[i] <= lineWidth {
			main = append(main, i)
			used += columnGap + widths[i]
		}
	}
	// The names get any room the other columns leave, for the longest of
	// them that it can hold: a longer one has its own line anyway.
	room := widths[0] + max(0, lineWidth-used)
	for _, row := range measured {
		if len(row) > 0 && width(row[0]) <= room && width(row[0]) > widths[0] {
			used += width(row[0]) - widths[0]
			widths[0] = width(row[0])
		}
	}

	// writeMain writes the main line, and says whether the verdict's reasons
	// fitted on it, after the last column. The first cell wraps if it is
	// long; if it cannot (a long path), it has a line of its own and the
	// other columns come under it.
	writeMain := func(row []string, verdict string) (wholeVerdict bool) {
		first := []string{""}
		if len(row) > 0 {
			first = cut(row[0], widths[0])
		}
		columns := ""
		for n, i := range main[1:] {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			if i == verdictAt && n == len(main)-2 && verdict != "" {
				if used-widths[i]+width(verdict) <= lineWidth {
					cell, wholeVerdict = verdict, true
				}
			}
			columns += strings.Repeat(" ", columnGap) + pad(cell, widths[i])
		}
		margin := strings.Repeat(" ", indent)
		write := func(line string) { text.WriteString(strings.TrimRight(line, " ") + "\n") }
		if slices.ContainsFunc(first, func(piece string) bool { return width(piece) > widths[0] }) {
			for _, piece := range first {
				write(margin + piece)
			}
			if strings.TrimSpace(columns) != "" {
				write(margin + pad("", widths[0]) + columns)
			}
			return wholeVerdict
		}
		write(margin + pad(first[0], widths[0]) + columns)
		for _, piece := range first[1:] {
			write(margin + piece)
		}
		return wholeVerdict
	}

	labels := 0 // the width of the widest label
	for i, name := range names {
		if i == verdictAt || !slices.Contains(main, i) {
			labels = max(labels, width(name)+1)
		}
	}
	// writeDetails writes the cells that are not on the main line: together
	// on one line if they all fit, and otherwise each on its own.
	writeDetails := func(cells []int, values []string) {
		margin := strings.Repeat(" ", indent+detailIndent)
		together, alone := []string{}, []string{}
		for n, i := range cells {
			label := ""
			if i < len(names) {
				label = sentenceCase(names[i]) + ":"
				together = append(together, label+" "+values[n])
				label = pad(label, labels+columnGap)
			} else {
				together = append(together, values[n])
			}
			hang := strings.Repeat(" ", width(margin+label))
			alone = append(alone, wrapFix(margin+label+values[n], hang)...)
		}
		if one := margin + strings.Join(together, "   "); len(cells) > 1 && width(one) <= lineWidth {
			alone = []string{one}
		}
		for _, line := range alone {
			text.WriteString(line + "\n")
		}
	}

	if headed {
		writeMain(names, "")
	}
	for r, row := range rows {
		verdict := ""
		if more[r] != "" {
			verdict = row[verdictAt]
		}
		wholeVerdict := writeMain(short[r], verdict)
		quiet := brief != nil && brief(row)
		cells, values := []int{}, []string{}
		for i := 1; i < len(row); i++ {
			value := ""
			switch {
			case i == verdictAt && !slices.Contains(main, i):
				value = row[i] // no room on the main line for the verdict
			case i == verdictAt:
				if !wholeVerdict {
					value = more[r]
				}
			case !quiet && !slices.Contains(main, i):
				value = row[i]
			}
			if value != "" {
				cells, values = append(cells, i), append(values, value)
			}
		}
		writeDetails(cells, values)
	}
}

// splitVerdict parts a verdict from what follows it: "recommended; also
// allows: ..." and "non-compliant (end of life)".
func splitVerdict(cell string) (verdict, more string) {
	at := len(cell)
	for _, mark := range []string{"; ", " ("} {
		if found := strings.Index(cell, mark); found >= 0 {
			at = min(at, found)
		}
	}
	more = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cell[at:]), ";"))
	return cell[:at], more
}

// cut wraps a name at its spaces into pieces of at most the given width. A
// word longer than that, such as a path, is left whole.
func cut(text string, to int) []string {
	pieces := []string{""}
	for n, word := range strings.Split(text, " ") {
		last := len(pieces) - 1
		switch {
		case n == 0:
			pieces[last] = word
		case width(pieces[last])+1+width(word) <= to:
			pieces[last] += " " + word
		default:
			pieces = append(pieces, word)
		}
	}
	return pieces
}
