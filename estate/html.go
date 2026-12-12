package estate

// This file lays the report out as one self-contained web page: the data,
// the styles and the small script are all in the file, so it opens in any
// browser with no server and no internet.
//
// The page comes from report.html. html/template escapes everything put
// into it, which matters because names and banners come from the machines
// scanned.

import (
	_ "embed"
	"html/template"
	"io"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/host/hostscan"
)

//go:embed report.html
var page string

// section is one table of the page.
type section struct {
	Title, NameHeading, ServiceHeading, Empty string
	Items                                     []Item
	Count                                     Count
}

// WriteHTML writes the report as a web page.
func WriteHTML(w io.Writer, report *Report) error {
	parsed, err := template.New("report").Funcs(template.FuncMap{
		"word":  hostscan.AnswerWord,
		"class": func(answer string) string { return strings.Fields(answer + " x")[0] },
	}).Parse(page)
	if err != nil {
		return err
	}

	// The sites, for the filter.
	seen := map[string]bool{}
	sites := []string{}
	for _, items := range [][]Item{report.Servers, report.Machines, report.Clients, report.Images} {
		for _, item := range items {
			if item.Site != "" && !seen[item.Site] {
				seen[item.Site] = true
				sites = append(sites, item.Site)
			}
		}
	}
	sort.Strings(sites)

	return parsed.Execute(w, map[string]any{
		"Report": report,
		"Made":   report.Made.Format("2006-01-02 15:04 UTC"),
		"Sites":  sites,
		"Sections": []section{
			{"Servers", "Server", "Service", "No server scans in the results file.", report.Servers, CountItems(report.Servers)},
			{"Machines", "Machine", "Operating system", "No host scans in the results file: run \"clavesight host\" on each machine to see why servers are not ready.", report.Machines, CountItems(report.Machines)},
			{"Container images", "Image", "Machine", "No container images found by the host scans.", report.Images, CountItems(report.Images)},
			{"Clients", "Client", "Protocol", "No clients in the results file (listening mode, -listen, records them).", report.Clients, CountItems(report.Clients)},
		},
	})
}
