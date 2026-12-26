package output

// This file lays the readiness report out as CSV, one line per server,
// machine, client or failed target, for a spreadsheet. It is read by people, so the
// answers are in the words of the readable reports ("ready", "not ready":
// hostreport.AnswerWord), not the JSON's short values.

import (
	"encoding/csv"
	"io"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
)

// WriteReadinessCSV writes the readiness report as CSV.
func WriteReadinessCSV(w io.Writer, report *estate.Report) error {
	// A byte order mark first: without it Excel reads the file as the
	// local code page and garbles any name that is not plain ASCII.
	if _, err := io.WriteString(w, "\uFEFF"); err != nil {
		return err
	}
	out := csv.NewWriter(w)
	write := func(cells ...string) {
		for i := range cells {
			// No control codes, then no formula: trimmed first, so that a
			// removed code cannot leave a space in front of an "=".
			cells[i] = safeCell(strings.TrimSpace(oneLine(cells[i])))
		}
		out.Write(cells) // any error is returned by out.Error below
	}
	header := []string{"kind", "answer", "name", "site", "service", "tls", "ssh", "data_at_rest", "reasons", "runs_on", "runs_on_answer", "serves", "checked", "tpm", "certificates", "certificate_lines", "vpn", "key_exchange", "certificate_or_host_key", "pq_readiness"}
	// A check added later gets a column of its own at the end, so that the
	// columns programs already read stay where they are.
	added := []string{}
	for _, own := range report.Answers {
		if own.Protocol != hostreport.AnswerVPN && own.Protocol != hostreport.AnswerDisk {
			added = append(added, own.Protocol)
			header = append(header, strings.ReplaceAll(strings.ToLower(own.Label), " ", "_"))
		}
	}
	for _, own := range report.Proof { // the certificates have a column above
		if own.Protocol != hostreport.AnswerCertificate {
			added = append(added, own.Protocol)
			header = append(header, strings.ReplaceAll(strings.ToLower(own.Label), " ", "_"))
		}
	}
	write(header...)
	rows := func(kind string, items []estate.Item) {
		for _, item := range items {
			cells := []string{kind, answerCell(item.Answer), item.Name, item.Site, item.Service, answerCell(item.AnswerFor(hostreport.AnswerTLS)), answerCell(item.AnswerFor(hostreport.AnswerSSH)), answerCell(item.AnswerFor(hostreport.AnswerDisk)),
				strings.Join(item.Reasons, "; "), item.RunsOn, answerCell(item.RunsOnAnswer),
				strings.Join(item.Serves, "; "), item.Checked.Format("2006-01-02T15:04:05Z07:00"), item.TPM,
				answerCell(item.AnswerFor(hostreport.AnswerCertificate)), strings.Join(item.CertificateLines, "; "), answerCell(item.AnswerFor(hostreport.AnswerVPN)),
				item.KeyExchange(), item.Proof(), item.Overall()}
			for _, protocol := range added {
				cells = append(cells, answerCell(item.AnswerFor(protocol)))
			}
			write(cells...)
		}
	}
	rows("server", report.Servers)
	rows("machine", report.Machines)
	rows("client", report.Clients)
	rows("image", report.Images)
	// A target that could not be scanned has only a kind, an answer and a
	// name. Its other cells are empty, as many as the header has columns,
	// so every row has the same number of cells (which strict CSV readers
	// require).
	for _, target := range report.NotScanned {
		row := make([]string, len(header))
		row[0], row[1], row[2] = "not scanned", answerCell(estate.Unknown), target
		write(row...)
	}
	out.Flush()
	return out.Error()
}

// answerCell is an answer in the readable reports' words; an empty answer (not
// applicable) stays empty.
func answerCell(answer string) string {
	if answer == "" {
		return ""
	}
	return hostreport.AnswerWord(answer)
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
