package layout

// The tables of an OpenSSH settings section of the host report. The
// machine's SSH server and its SSH client list the same kinds of things (the
// ciphers and MACs a file allows, the certificate authorities it trusts), so
// both draw them with these.

import (
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// SymmetricSettingRows are the Ciphers and MACs lines of an SSH server's or
// client's settings table. program is "sshd" or "ssh", for "not set".
func SymmetricSettingRows(ciphers, ciphersSetIn, macs, macsSetIn, program string) [][]string {
	rows := [][]string{}
	for _, setting := range []struct{ name, value, setIn string }{
		{"Ciphers:", ciphers, ciphersSetIn},
		{"MACs:", macs, macsSetIn},
	} {
		value := setting.value
		if value == "" {
			value = "not set: " + program + "'s default list applies"
		}
		rows = append(rows, []string{setting.name, value})
		if setting.setIn != "" {
			rows = append(rows, []string{"Set in:", setting.setIn})
		}
	}
	return rows
}

// AlgorithmsLabel heads the table of the algorithms the settings above it
// allow: it comes after them, and a reader should not take it for part of
// them. The table holds only ciphers and MACs (symmetric algorithms) unless
// the file itself sets key exchange or host key algorithms, which the crypto
// policy's lists otherwise cover; then it is headed more generally.
func AlgorithmsLabel(withKeyExchange bool) string {
	if withKeyExchange {
		return "Algorithms the settings above allow:"
	}
	return "Symmetric algorithms (ciphers and MACs) the settings above allow:"
}

// SymmetricRows are the algorithm table's rows for the ciphers and MACs a
// setting allows, with their verdicts from v.
func SymmetricRows(d subject.Drawing, v *judgement.Report, cipherPart string, ciphers []settingreport.Algorithm, macPart string, macs []settingreport.Algorithm) [][]string {
	rows := [][]string{}
	for _, a := range ciphers {
		rows = append(rows, []string{a.Name + " (cipher)", d.VerdictCell(v.Of(cipherPart, a.Name))})
	}
	for _, a := range macs {
		rows = append(rows, []string{a.Name + " (MAC)", d.VerdictCell(v.Of(macPart, a.Name))})
	}
	return rows
}

// AuthorityKeys lists the certificate authority keys a server or client
// trusts, each with its classification. With no heading, the caller has
// written one of its own (a part heading), and the table goes under it.
func AuthorityKeys(d subject.Drawing, heading string, keys []opensshreport.AuthorityKey, v *judgement.Report, part string) {
	if len(keys) == 0 {
		return
	}
	tableAt := 4
	if heading != "" {
		d.Label(4, heading)
		tableAt = 6
	}
	rows := [][]string{}
	for _, key := range keys {
		if key.Note != "" {
			rows = append(rows, []string{key.File, key.Note})
			continue
		}
		who := key.Hosts
		if who == "" {
			who = "(any user)"
		}
		rows = append(rows, []string{who, certinfo.KeyText(key.Kind, int(key.Bits), key.Curve) + ", " + key.SHA256Fingerprint,
			d.VerdictCell(v.Of(part, opensshreport.AuthorityItem(key.File, certinfo.KeyText(key.Kind, int(key.Bits), key.Curve))))})
	}
	d.NamedTable(tableAt, []string{"FOR", "KEY", d.VerdictColumn()}, rows)
}
