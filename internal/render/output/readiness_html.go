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
	"html/template"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

//go:embed readiness.html
var readinessPage string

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
	Count                                     estate.Count
	Prefix                                    string
}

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

// WriteReadinessHTML writes the readiness report as a web page.
func WriteReadinessHTML(w io.Writer, report *estate.Report) error {
	parsed, err := template.New("report").Funcs(template.FuncMap{
		"word":  hostreport.AnswerWord,
		"fix":   hostreport.FixText,
		"class": func(answer string) string { return strings.Fields(answer + " x")[0] },
		"ref":   func(prefix string, i int) string { return prefix + strconv.Itoa(i+1) },
		"lines": refLines,
		"own":   func(item estate.Item) []ownAnswer { return ownAnswers(report.Answers, item) },
	}).Parse(readinessPage)
	if err != nil {
		return err
	}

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

	var page strings.Builder
	err = parsed.Execute(&page, map[string]any{
		"Report":       report,
		"SettingsOnly": estate.SettingsOnly(report.Machines),
		"Made":         report.Made.Format("2006-01-02 15:04 UTC"),
		"Sites":        sites,
		"Sections": []readinessSection{
			{"Servers", "Server", "Service", "No server scans in the results file.", report.Servers, estate.CountItems(report.Servers), "S"},
			{"Machines", "Machine", "Operating system", "No host scans in the results file: run \"clavesight host\" on each machine to see why servers are not ready.", report.Machines, estate.CountItems(report.Machines), "M"},
			{"Container images", "Image", "Machine", "No container images found by the host scans.", report.Images, estate.CountItems(report.Images), "I"},
			{"Clients", "Client", "Protocol", "No clients in the results file (listening mode, -listen, records them).", report.Clients, estate.CountItems(report.Clients), "C"},
		},
	})
	if err != nil {
		return err
	}
	// html/template stops a name being read as HTML, but passes control
	// codes through, which matter if the file is shown in a terminal. They
	// are taken out of the whole page, keeping its line breaks.
	_, err = io.WriteString(w, printable(page.String()))
	return err
}
