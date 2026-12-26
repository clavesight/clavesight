package output

// This file lays the readiness report out as one self-contained web page: the data,
// the styles and the small script are all in the file, so it opens in any
// browser with no server and no internet.
//
// The page comes from readiness.html. html/template escapes everything put
// into it, which matters because names and banners come from the machines
// scanned.

import (
	_ "embed"
	"html"
	"html/template"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

// The overview of the readiness report is written apart from its page, so
// that every page that has one (the readiness page, "report --full" and the
// page of several targets) has the same boxes, filters and sorting (see
// overviewHTML): overviewPage is its template, overviewCSS its styles, every
// rule of which starts with ".overview" so that they cannot change the rest
// of a page, and overviewScript its script. The page around it is the one
// every web report has (html.go).
//
//go:embed overview.html
var overviewPage string

//go:embed overview.css
var overviewCSS string

//go:embed overview.js
var overviewScript string

// ownAnswer is one of a machine's answers beside TLS and SSH, as the page
// writes it.
type ownAnswer struct{ Name, Answer string }

// ownAnswers lists those the machine has.
func ownAnswers(answers []subject.MachineAnswer, item estate.Item) []ownAnswer {
	found := []ownAnswer{}
	for _, own := range answers {
		if answer := item.AnswerFor(own.Protocol); answer != "" {
			found = append(found, ownAnswer{midSentence(own.Label), answer})
		}
	}
	return found
}

// midSentence gives a label as written inside a sentence: "Data at rest"
// becomes "data at rest", and "VPN" stays.
func midSentence(label string) string {
	if len(label) > 1 && label[1] >= 'a' && label[1] <= 'z' {
		return strings.ToLower(label[:1]) + label[1:]
	}
	return label
}

// readinessSection is one table of the page. Prefix is the letter its row
// references start with (S1, M1, I1, C1).
type readinessSection struct {
	Title, NameHeading, ServiceHeading, Empty string
	Items                                     []estate.Item
	KeyExchange, Overall                      []tally // Overall is empty for images
	// Certificates and Links say whether the table has the columns "Certificate
	// or host key" and "PQ readiness", and "Runs on". An image has neither: it is
	// judged on its software alone, and its machine is in its own column.
	Certificates, Links bool
	NoSoftware          int
	Prefix              string
}

// tally is how many of a section's items gave one answer.
type tally struct {
	Count       int
	Word, Class string
}

// pageSection makes a section of the page, counting its items' answers.
func pageSection(title, name, service, empty, prefix string, items []estate.Item) readinessSection {
	keyExchangeWords := estate.KeyExchangeWords
	if prefix == "M" || prefix == "I" { // machines and images have their own
		keyExchangeWords = estate.MachineWords
	}
	count := func(words []string, word func(estate.Item) string) []tally {
		tallies := []tally{}
		for i, n := range estate.CountWords(items, words, word) {
			tallies = append(tallies, tally{n, words[i], pageClass(words[i])})
		}
		return tallies
	}
	made := readinessSection{Title: title, NameHeading: name, ServiceHeading: service, Empty: empty, Items: items,
		KeyExchange: count(keyExchangeWords, estate.KeyExchangeOf), NoSoftware: estate.NoSoftware(items), Prefix: prefix}
	if prefix != "I" { // a container image has no overall answer
		made.Certificates, made.Links = true, true
		made.Overall = count(estate.OverallWords, estate.OverallOf)
		// "Key exchange not ready" is counted once, in the colour of the
		// worst of them (see overallClass).
		notReady := &made.Overall[slices.Index(estate.OverallWords, judgement.KeyExchangeNotReady)]
		notReady.Class = levelClass(levelFair)
		if slices.ContainsFunc(items, func(item estate.Item) bool {
			return statusLevel(item.Summary) == levelBad // only this answer can be
		}) {
			notReady.Class = levelClass(levelBad)
		}
	}
	return made
}

// pageClass is the page's colour for an answer's word: the same level as in
// the other reports, under this page's names for them.
func pageClass(word string) string { return levelClass(summaryLevel(word)) }

// levelClass is the page's name for a level.
func levelClass(level string) string {
	switch level {
	case levelGood:
		return "yes"
	case levelFair:
		return "partly"
	case levelBad:
		return "no"
	}
	return "unknown"
}

// overallClass is pageClass for an item's overall answer (see statusLevel).
func overallClass(item estate.Item) string { return levelClass(statusLevel(item.Summary)) }

// refLine is one entry of a list in a row, with the reference people can
// use to talk about it: the row's own reference, a dot and its number
// with a letter for what it is ("M1.r7" for a reason, "M1.c2" for a certificate).
type refLine struct{ Ref, Text string }

// refLines numbers the entries of one row's list. The reference of an
// entry does not change when the table is sorted or filtered.
func refLines(row, kind string, texts []string) []refLine {
	lines := make([]refLine, len(texts))
	for i, text := range texts {
		lines[i] = refLine{row + "." + kind + strconv.Itoa(i+1), text}
	}
	return lines
}

// overviewData is what the overview's template shows. parts has the number
// of the report each row links to, by the letter its references start with
// (S, M, C); it is nil on a page with no reports after it.
func overviewData(report *estate.Report, parts map[string][]int) map[string]any {
	// The sites, for the filter.
	seen := map[string]bool{}
	sites := []string{}
	for _, items := range [][]estate.Item{report.Servers, report.Machines, report.Clients, report.Images} {
		for _, item := range items {
			if item.Site != "" && !seen[item.Site] {
				seen[item.Site] = true
				sites = append(sites, item.Site)
			}
		}
	}
	sort.Strings(sites)

	return map[string]any{
		"Report":      report,
		"Made":        report.Made.Format("2006-01-02 15:04 UTC"),
		"Sites":       sites,
		"KeyExchange": estate.AllKeyExchangeWords,
		"Overall":     estate.OverallWords,
		"Parts":       parts,
		// ReportCount is how many reports follow the overview, if any do.
		"ReportCount": reportCount(parts),
		"Sections": []readinessSection{
			pageSection("Servers", "Server", "Service", "No server scans in the results file.", "S", report.Servers),
			pageSection("Machines", "Machine", "Operating system", "No host scans in the results file: run \"clavesight host\" on each machine to see why servers are not ready.", "M", report.Machines),
			pageSection("Container images", "Image", "Machine", "No container images found by the host scans.", "I", report.Images),
			pageSection("Clients", "Client", "Protocol", "No clients in the results file (clavesight listen records them).", "C", report.Clients),
		},
	}
}

// reportCount is how many reports the parts say follow the overview: each
// is linked from one or more rows, by its number.
func reportCount(parts map[string][]int) int {
	most := 0
	for _, numbers := range parts {
		for _, number := range numbers {
			most = max(most, number)
		}
	}
	return most
}

// overviewTemplate parses the overview's template, with the template of a
// piece of page to put it in.
func overviewTemplate(report *estate.Report, page string) (*template.Template, error) {
	return template.New("report").Funcs(template.FuncMap{
		// exact escapes the text, and draws the paths and exact names in it as such (paths.go).
		"exact": func(text string) template.HTML { return template.HTML(markExact(text, html.EscapeString)) },
		"word":  hostreport.AnswerWord,
		"class": func(answer string) string { return strings.Fields(answer + " x")[0] },
		"ref":   func(prefix string, i int) string { return prefix + strconv.Itoa(i+1) },

		"mark":            pageClass,
		"overall":         overallClass,
		"keyExchangeRank": func(word string) int { return slices.Index(estate.AllKeyExchangeWords, word) },
		"overallRank":     func(word string) int { return slices.Index(estate.OverallWords, word) },
		"reason":          keyExchangeReason,
		"lines":           refLines,
		"own":             func(item estate.Item) []ownAnswer { return ownAnswers(report.Answers, item) },
	}).Funcs(template.FuncMap{
		// part is the number of the report that row i of a section links
		// to, or 0 if it has none.
		"part": func(parts map[string][]int, prefix string, i int) int {
			if numbers := parts[prefix]; i < len(numbers) {
				return numbers[i]
			}
			return 0
		},
	}).Parse(overviewPage + page)
}

// overviewHTML writes the overview of the readiness report as a piece of a
// web page: the boxes of totals, the search and menus, and a table for each
// kind of thing. The page it goes into has to hold overviewCSS and
// overviewScript. A row links to its report with the number parts gives it.
func overviewHTML(report *estate.Report, parts map[string][]int) (string, error) {
	parsed, err := overviewTemplate(report, `{{define "piece"}}<div class="overview">{{template "overview" .}}</div>{{end}}`)
	if err != nil {
		return "", err
	}
	var piece strings.Builder
	if err := parsed.ExecuteTemplate(&piece, "piece", overviewData(report, parts)); err != nil {
		return "", err
	}
	return piece.String(), nil
}

// WriteReadinessHTML writes the readiness report as a web page: the page
// every report has, with the overview in it.
func WriteReadinessHTML(w io.Writer, report *estate.Report) error {
	overview, err := overviewHTML(report, nil)
	if err != nil {
		return err
	}
	text := &document{html: true}
	writeReadiness(text, report, overview)
	return writeOut(w, text)
}
