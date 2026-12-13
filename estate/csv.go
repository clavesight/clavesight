package estate

// This file lays the report out as CSV, one line per server, machine,
// client or failed target, for a spreadsheet. It is read by people, so the
// answers are in the words of the readable reports ("ready", "not ready":
// hostscan.AnswerWord), not the JSON's short values.

import (
	"encoding/csv"
	"io"
	"strings"

	"github.com/clavesight/clavesight/host/hostscan"
)

// WriteCSV writes the report as CSV.
func WriteCSV(w io.Writer, report *Report) error {
	out := csv.NewWriter(w)
	write := func(cells ...string) {
		for i := range cells {
			cells[i] = safeCell(cells[i])
		}
		out.Write(cells) // any error is returned by out.Error below
	}
	write("kind", "answer", "name", "site", "service", "tls", "ssh", "data_at_rest", "reasons", "runs_on", "runs_on_answer", "serves", "checked", "tpm", "certificates", "certificate_lines", "vpn")
	rows := func(kind string, items []Item) {
		for _, item := range items {
			write(kind, word(item.Answer), item.Name, item.Site, item.Service, word(item.TLS), word(item.SSH), word(item.DataAtRest),
				strings.Join(item.Reasons, "; "), item.RunsOn, word(item.RunsOnAnswer),
				strings.Join(item.Serves, "; "), item.Checked.Format("2006-01-02T15:04:05Z07:00"), item.TPM,
				word(item.Certificates), strings.Join(item.CertificateLines, "; "), word(item.VPN))
		}
	}
	rows("server", report.Servers)
	rows("machine", report.Machines)
	rows("client", report.Clients)
	rows("image", report.Images)
	for _, target := range report.NotScanned {
		write("not scanned", word(Unknown), target, "", "", "", "", "", "", "", "", "", "", "", "", "")
	}
	out.Flush()
	return out.Error()
}

// word is an answer in the readable reports' words; an empty answer (not
// applicable) stays empty.
func word(answer string) string {
	if answer == "" {
		return ""
	}
	return hostscan.AnswerWord(answer)
}

// safeCell stops a spreadsheet treating a cell as a formula. Much of the
// text comes from the machines scanned (banners, server names), and a cell
// starting with = + - or @ would be run when the file is opened.
func safeCell(text string) string {
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) {
		return "'" + text
	}
	return text
}
