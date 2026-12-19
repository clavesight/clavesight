// Package estate builds the post-quantum readiness report of a whole
// environment from a results file: which servers, clients and machines are
// not ready, why, and which server runs on which machine.
//
// It judges one thing only: can post-quantum key exchange (ML-KEM, or
// sntrup761 for SSH) be used? That is what protects traffic recorded today
// from being decrypted later. It is worked out from the facts in the
// reports; the security policy plays no part. Certificates and signatures
// are not considered in the answer: a machine's own certificates are shown
// beside it (Item.Certificates), for information only.
//
// Build collects everything once; the writers in package output
// (readiness.go, readiness_csv.go and readiness_html.go) only lay it out, so
// they always agree.
package estate

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject"
)

// The answers. They are the host scan's, so the words match everywhere.
const (
	Yes     = hostreport.ReadyYes
	Partly  = hostreport.ReadyPartly
	No      = hostreport.ReadyNo
	Unknown = hostreport.ReadyUnknown
	None    = hostreport.ReadyNone // a machine with no TLS or SSH software found
)

// Report is the whole readiness report.
type Report struct {
	Source   string    `json:"source"` // the results file (and site)
	Made     time.Time `json:"made"`
	Servers  []Item    `json:"servers"`
	Machines []Item    `json:"machines"`
	Clients  []Item    `json:"clients"`

	// Images are the container images found on machines, each judged alone.
	Images []Item `json:"images"`

	// NotScanned lists targets whose latest scan failed.
	NotScanned []string `json:"not_scanned"`

	// Answers describes the answers of their own that a machine can have,
	// in the order the reports show them.
	Answers []subject.MachineAnswer `json:"-"`

	// HarvestNow are the answers that count towards a machine's overall
	// answer (subject.Set.HarvestNowAnswers).
	HarvestNow []subject.MachineAnswer `json:"-"`
}

// AnswerFor is a machine's own answer for the parts' protocol ("VPN"), "" if
// it has none.
func (item Item) AnswerFor(protocol string) string {
	switch protocol {
	case "VPN":
		return item.VPN
	case "Disk":
		return item.DataAtRest
	}
	return item.OtherAnswers[protocol]
}

// Item is one server, machine or client.
type Item struct {
	Name    string `json:"name"`
	Site    string `json:"site,omitempty"`
	Service string `json:"service"` // for a machine, its operating system
	Answer  string `json:"answer"`  // Yes, Partly, No, Unknown or None

	// TLS, SSH and VPN are a machine's answers about key exchange (VPN
	// only where VPN settings were found). DataAtRest (encrypted disks) is
	// shown beside them but does not change Answer.
	TLS        string `json:"tls,omitempty"`
	SSH        string `json:"ssh,omitempty"`
	VPN        string `json:"vpn,omitempty"`
	DataAtRest string `json:"data_at_rest,omitempty"`

	// OtherAnswers are a machine's answers from checks that have no field
	// above, by the protocol of their parts (see AnswerFor).
	OtherAnswers map[string]string `json:"other_answers,omitempty"`

	// Reasons say why. For a machine they are the parts that are not
	// ready (or all of them, if it is ready).
	Reasons []string `json:"reasons"`

	// Fixes says what it takes to make a machine or image ready: see
	// hostreport.PQReadiness.Fixes. Empty for a server or client, where it
	// cannot be told from outside.
	Fixes []string `json:"fixes,omitempty"`

	// RunsOn names the machine a server or client is on, with that
	// machine's answer; NotLinked says why it could not be told.
	RunsOn       string `json:"runs_on,omitempty"`
	RunsOnAnswer string `json:"runs_on_answer,omitempty"`
	NotLinked    string `json:"not_linked,omitempty"`

	// Certificates is the host scan's answer for the machine's own
	// certificates, and CertificateLines one line for each, with the
	// service that uses it. For information only: they never change Answer
	// (a certificate's signature matters when a quantum computer can break
	// it, not for traffic recorded today).
	Certificates     string   `json:"certificates,omitempty"`
	CertificateLines []string `json:"certificate_lines,omitempty"`

	// TPM is a machine's security chip, for information only.
	TPM string `json:"tpm,omitempty"`

	// Serves lists the servers found to run on a machine.
	Serves []string `json:"serves,omitempty"`

	Checked time.Time `json:"checked"` // when it was scanned
}

// Count is how many items gave each answer.
type Count struct {
	No, Partly, Unknown, Yes, None, Total int
}

// CountItems counts a list's answers.
func CountItems(items []Item) Count {
	count := Count{Total: len(items)}
	for _, item := range items {
		switch item.Answer {
		case No:
			count.No++
		case Partly:
			count.Partly++
		case Yes:
			count.Yes++
		case None:
			count.None++
		default:
			count.Unknown++
		}
	}
	return count
}

// SettingsOnly counts the items that changes of settings would make ready,
// with no newer software.
func SettingsOnly(items []Item) int {
	count := 0
	for _, item := range items {
		if slices.Equal(item.Fixes, []string{hostreport.FixSettings}) {
			count++
		}
	}
	return count
}

// fixNote ends the reason for a part that is not ready with what it takes to
// change that, where known.
func fixNote(part hostreport.PQPart) string {
	switch {
	case part.PostQuantum != No:
		return ""
	case part.Fix == hostreport.FixSettings:
		return " [needs a settings change]"
	case part.Fix == hostreport.FixSoftware:
		return " [needs newer software]"
	}
	return ""
}

// Build makes the report from the newest records (results.Latest).
func Build(subjects subject.Set, servers, clients, hosts []results.Record, failed []string, source string) *Report {
	report := &Report{
		Source:     source,
		Made:       time.Now().UTC(),
		Servers:    []Item{},
		Machines:   []Item{},
		Clients:    []Item{},
		Images:     []Item{},
		NotScanned: append([]string{}, failed...),
		Answers:    subjects.MachineAnswers(),
		HarvestNow: subjects.HarvestNowAnswers(),
	}

	// The machines first, so servers can be linked to them.
	machines := map[string]*Item{} // by results.HostKey
	for _, record := range hosts {
		item := machineItem(report.HarvestNow, report.Answers, record)
		machines[results.HostKey(record)] = &item
	}

	// link fills in which machine a server or client is on.
	link := func(item *Item, record results.Record, address string, local, isServer bool) {
		match := results.MatchHost(record, address, local, hosts)
		item.NotLinked = match.Why
		if match.Host == nil {
			return
		}
		machine := machines[results.HostKey(*match.Host)]
		item.RunsOn, item.RunsOnAnswer = machine.Name, machine.Answer
		if isServer {
			machine.Serves = append(machine.Serves, item.Name)
		}
	}

	// QUIC services scanned on their own (a "protocol=quic" line, often
	// written by nmap-to-list for UDP port 443). The same service may also
	// have been scanned because a web server advertised it; that copy is
	// then left out below, so each QUIC service has one line.
	scannedOnItsOwn := map[string]bool{}
	for _, record := range servers {
		if record.Server.Protocol == netreport.ProtocolQUIC {
			scannedOnItsOwn[results.ServerKey(record)] = true
		}
	}

	for _, record := range servers {
		// A server that redirected to another (-follow-redirects) has the
		// other's scan inside its report, and a web server the scan of the
		// QUIC (HTTP/3) service it advertised: each gets its own line, so
		// the readiness report shows which of them needs work.
		name := results.ServerLabel(record)
		addLine := func(server *netreport.Server, label string) {
			item := serverItem(subjects, server)
			item.Name, item.Site, item.Checked = label, record.Site, record.SavedAt
			target := server.Target
			local := results.IsLocal(target.Host) || results.IsLocal(target.IPAddress)
			link(&item, record, target.IPAddress, local, true)
			report.Servers = append(report.Servers, item)
		}
		for server := record.Server; server != nil; server = server.RedirectScan {
			addLine(server, name)
			if quic := server.QUICScan; quic != nil && !alsoOnItsOwn(record, quic, scannedOnItsOwn) {
				// "www.example.com:443, QUIC on UDP port 443", naming the
				// host only when the advert pointed to another one.
				where := "UDP port " + quic.Target.Port.String()
				if quic.Target.Host != server.Target.Host {
					where = quic.Target.Host + " " + where
				}
				addLine(quic, name+", QUIC on "+where)
			}
			if next := server.RedirectScan; next != nil {
				name = next.Target.Host + ":" + next.Target.Port.String() + " (redirected from " + results.ServerLabel(record) + ")"
			}
		}
	}

	for _, record := range clients {
		item := clientItem(subjects, record.Client)
		item.Name, item.Site, item.Checked = results.ClientLabel(record), record.Site, record.SavedAt
		address := record.Client.Client.IPAddress
		link(&item, record, address, results.IsLocal(address), false)
		report.Clients = append(report.Clients, item)
	}

	for _, record := range hosts {
		report.Machines = append(report.Machines, *machines[results.HostKey(record)])
	}

	for _, record := range hosts {
		report.Images = append(report.Images, imageItems(record)...)
	}

	worstFirst(report.Images)
	worstFirst(report.Servers)
	worstFirst(report.Machines)
	worstFirst(report.Clients)
	return report
}

// worstFirst sorts: not ready, partly, unknown, ready; then by name.
func worstFirst(items []Item) {
	rank := map[string]int{No: 0, Partly: 1, Unknown: 2, Yes: 3, None: 4}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if rank[a.Answer] != rank[b.Answer] {
			return rank[a.Answer] < rank[b.Answer]
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}

// serverItem answers for one server scan.
func serverItem(subjects subject.Set, server *netreport.Server) Item {
	item := Item{Service: server.Service}
	reason := "the report has no results"
	item.Answer = Unknown
	// The protocols that are subjects answer for themselves.
	for _, s := range subjects.Servers {
		if s.Present(server) {
			answer := s.Readiness(server)
			if len(answer.Reasons) > 0 {
				item.Answer, item.Reasons = answer.Answer, answer.Reasons
				return item
			}
			item.Answer, reason = answer.Answer, answer.Why
			break
		}
	}
	item.Reasons = []string{reason}
	return item
}

// machineItem turns a host scan's own readiness summary into an item.
// imageItems are the container images found on one machine.
func imageItems(record results.Record) []Item {
	items := []Item{}
	if record.Host.PQReadiness == nil {
		return items
	}
	for _, image := range record.Host.PQReadiness.Images {
		item := Item{Name: image.Name, Site: record.Site, Service: "on " + results.HostLabel(record),
			TLS: image.TLS, SSH: image.SSH, Answer: combine(image.TLS, image.SSH),
			Reasons: []string{}, Checked: record.SavedAt, Fixes: hostreport.FixKinds(image.Parts)}
		for _, part := range hostreport.GroupParts(image.Parts) {
			if item.Answer == Yes || part.PostQuantum != Yes {
				item.Reasons = append(item.Reasons, part.Protocol+": "+part.What+": "+part.Why+" ("+part.Path+")"+part.Copies()+fixNote(part.PQPart))
			}
		}
		items = append(items, item)
	}
	return items
}

func machineItem(harvestNow, answers []subject.MachineAnswer, record results.Record) Item {
	machine := record.Host.Machine
	item := Item{
		Name:    results.HostLabel(record),
		Site:    record.Site,
		Service: machine.OSName,
		Checked: record.SavedAt,
		Reasons: []string{},
	}
	if chip := record.Host.TPM; chip != nil {
		item.TPM = chip.String()
	}
	readiness := record.Host.PQReadiness
	if readiness == nil {
		item.Answer = Unknown
		item.Reasons = []string{"scanned by an older version of clavesight: run \"clavesight host\" there again"}
		return item
	}
	item.TLS, item.SSH, item.VPN, item.DataAtRest = readiness.TLS, readiness.SSH, readiness.VPN, readiness.DataAtRest
	counted := []string{}
	for _, own := range harvestNow {
		counted = append(counted, readiness.Answer(own.Protocol))
	}
	beside := map[string]bool{} // answers shown but not counted
	for _, own := range answers {
		if !own.HarvestNow {
			beside[own.Protocol] = true
		}
		if other, found := readiness.Other[own.Protocol]; found {
			if item.OtherAnswers == nil {
				item.OtherAnswers = map[string]string{}
			}
			item.OtherAnswers[own.Protocol] = other
		}
	}
	item.Answer = combine(counted...)
	item.Fixes = readiness.Fixes

	// What is in use first, listening before the rest; unused finds last.
	rank := map[string]int{hostreport.UseListening: 0, hostreport.UseRunning: 1, hostreport.UseLinked: 2, "": 3, hostreport.UseNotSeen: 4}
	parts := slices.Clone(readiness.Parts)
	sort.SliceStable(parts, func(i, j int) bool { return rank[parts[i].Use] < rank[parts[j].Use] })

	item.Certificates = readiness.Certificates
	for _, part := range parts {
		if part.Protocol == "Certificate" {
			item.CertificateLines = append(item.CertificateLines, certificateLine(part))
		}
	}
	for _, part := range hostreport.GroupParts(parts) {
		if part.Protocol == "Certificate" {
			continue // listed on their own, for information
		}
		if (item.Answer == Yes && !beside[part.Protocol]) || part.PostQuantum != Yes {
			reason := part.Protocol + ": " + part.What + ": " + part.Why
			if part.Path != "" {
				reason += " (" + part.Path + ")" + part.Copies()
			}
			if part.In != "" {
				reason += " in " + part.In
			}
			switch part.Use {
			case hostreport.UseListening, hostreport.UseRunning:
				reason += " [in use: " + part.UsedBy + "]"
			case hostreport.UseLinked:
				reason += " [" + record.Host.Running.NoUser() + "; installed software that does: " + part.UsedBy + "]"
			case hostreport.UseNotSeen:
				reason += " [on disk, " + record.Host.Running.Idle() + "]"
			}
			reason += fixNote(part.PQPart)
			item.Reasons = append(item.Reasons, reason)
		}
	}
	return item
}

// certificateLine is one machine certificate as a line: what it is, the
// answer for its key and chain, and the service using it.
func certificateLine(part hostreport.PQPart) string {
	line := part.What + ": " + part.PostQuantum + " (" + part.Why + ")"
	switch part.Use {
	case hostreport.UseListening, hostreport.UseRunning:
		line += " [used by " + part.UsedBy + ", running]"
	case hostreport.UseNotSeen:
		line += " [named by " + part.UsedBy + ", not running]"
	default:
		if part.UsedBy != "" {
			line += " [named by " + part.UsedBy + "]"
		}
	}
	return line
}

// combine makes one answer from a machine's TLS and SSH answers and those
// like VPN's that count with them (an image has TLS and SSH only). An empty answer, or "none", counts for
// nothing.
func combine(answers ...string) string {
	has := func(answer string) bool { return slices.Contains(answers, answer) }
	switch {
	case has(Partly) || (has(Yes) && has(No)):
		return Partly
	case has(No):
		return No
	case has(Unknown):
		return Unknown
	case has(Yes):
		return Yes
	}
	return None
}

// alsoOnItsOwn says whether a QUIC scan made because a web server
// advertised it is the same service as one scanned on its own: the same
// host, port, server name sent, site and machine (results.ServerKey).
func alsoOnItsOwn(record results.Record, quic *netreport.Server, scannedOnItsOwn map[string]bool) bool {
	copied := record
	copied.Server = quic
	return scannedOnItsOwn[results.ServerKey(copied)]
}
