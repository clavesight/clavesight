// Package estate builds the post-quantum readiness report of a whole
// environment from a results file: which servers, clients and machines are
// not ready, why, and which server runs on which machine.
//
// Each item has the three answers that head its own report: harvest now,
// decrypt later (key exchange: ML-KEM, or sntrup761 for SSH); its
// certificate or host key; and the two together, overall. They come from the
// same code as the report's (subject.Set and package hostanswer), so the two
// cannot disagree. Item.Answer keeps the older, narrower question, "can
// post-quantum key exchange be used?", for programs that read the JSON. All
// of it is worked out from the facts in the reports; the security policy
// plays no part.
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
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/hostanswer"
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

	// HarvestNow, Proof and Overall are the words of the three summary
	// lines, without their reasons: "partly protected", "not
	// post-quantum", "not yet". Proof is "not used" for a protocol with no
	// certificates or keys. A container image has HarvestNow only, as it
	// has no report of its own.
	HarvestNow string `json:"harvest_now"`
	Proof      string `json:"certificate_or_host_key,omitempty"`
	Overall    string `json:"overall,omitempty"`

	// HarvestReason is the reason the summary gives for HarvestNow, for the
	// readable reports.
	HarvestReason string `json:"-"`

	// Record is the saved result the item was made from, so that its full
	// report can follow the overview. A server that redirected has two
	// items with one Record. A container image has none.
	Record *results.Record `json:"-"`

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

	// Reasons say why Answer is what it is. For a machine they are the
	// parts that are not ready (or all of them, if it is ready).
	Reasons []string `json:"reasons"`

	// RunsOn names the machine a server or client is on, with that
	// machine's Answer and HarvestNow; NotLinked says why it could not be
	// told.
	RunsOn           string `json:"runs_on,omitempty"`
	RunsOnAnswer     string `json:"runs_on_answer,omitempty"`
	RunsOnHarvestNow string `json:"runs_on_harvest_now,omitempty"`
	NotLinked        string `json:"not_linked,omitempty"`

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

// Reports gives one item for each saved result that has a full report: the
// servers, then the machines, then the clients, in the order of their lines.
// A server that redirected has two lines and one report, and a container
// image is part of its machine's.
func (r *Report) Reports() []Item {
	seen := map[*results.Record]bool{}
	items := []Item{}
	for _, item := range slices.Concat(r.Servers, r.Machines, r.Clients) {
		if item.Record != nil && !seen[item.Record] {
			seen[item.Record] = true
			items = append(items, item)
		}
	}
	return items
}

// The words of the harvest now and overall lines, worst first, which is how
// the reports list and count them.
var (
	HarvestWords = []string{judgement.Exposed, judgement.PartlyProtected, judgement.Unknown, judgement.Protected}
	OverallWords = []string{judgement.NotYet, judgement.Unknown, judgement.PQCCapable, judgement.PQCSafe}
)

// CountWords counts the items with each of the words (HarvestWords or
// OverallWords), in their order. word picks the item's one.
func CountWords(items []Item, words []string, word func(Item) string) []int {
	counts := make([]int, len(words))
	for _, item := range items {
		if i := slices.Index(words, word(item)); i >= 0 {
			counts[i]++
		}
	}
	return counts
}

// HarvestNowOf and OverallOf are CountWords' ways of picking a word.
func HarvestNowOf(item Item) string { return item.HarvestNow }
func OverallOf(item Item) string    { return item.Overall }

// NoSoftware counts the machines with no TLS or SSH software found.
func NoSoftware(items []Item) int {
	count := 0
	for _, item := range items {
		if item.Answer == None {
			count++
		}
	}
	return count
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
	}

	// The machines first, so servers can be linked to them.
	machines := map[string]*Item{} // by results.HostKey
	for _, record := range hosts {
		item := machineItem(subjects, report.Answers, record)
		saved := record
		item.Record = &saved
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
		item.RunsOn, item.RunsOnAnswer, item.RunsOnHarvestNow = machine.Name, machine.Answer, machine.HarvestNow
		if isServer {
			machine.Serves = append(machine.Serves, item.Name)
		}
	}

	for _, record := range servers {
		// A server that redirected to another (--follow-redirects) has the
		// other's scan inside its report: each gets its own line, so the
		// readiness report shows which of them needs work. A web server's
		// QUIC (HTTP/3) service shares its line, as it shares its summary.
		name := results.ServerLabel(record)
		saved := record
		for server := record.Server; server != nil; server = server.RedirectScan {
			item := serverItem(subjects, server)
			item.Name, item.Site, item.Checked, item.Record = name, record.Site, record.SavedAt, &saved
			target := server.Target
			local := results.IsLocal(target.Host) || results.IsLocal(target.IPAddress)
			link(&item, record, target.IPAddress, local, true)
			report.Servers = append(report.Servers, item)
			if next := server.RedirectScan; next != nil {
				name = next.Target.Host + ":" + next.Target.Port.String() + " (redirected from " + results.ServerLabel(record) + ")"
			}
		}
	}

	for _, record := range clients {
		item := clientItem(subjects, record.Client)
		saved := record
		item.Name, item.Site, item.Checked, item.Record = results.ClientLabel(record), record.Site, record.SavedAt, &saved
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

// worstFirst sorts by harvest now, then overall (in the order of
// HarvestWords and OverallWords), then by name.
func worstFirst(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if x, y := slices.Index(HarvestWords, a.HarvestNow), slices.Index(HarvestWords, b.HarvestNow); x != y {
			return x < y
		}
		if x, y := slices.Index(OverallWords, a.Overall), slices.Index(OverallWords, b.Overall); x != y {
			return x < y
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}

// summarised fills in the three answers from the summary lines of an item's
// own report.
func (item *Item) summarised(summary subject.Summary) {
	item.HarvestNow, item.HarvestReason = summary.Harvest.State, summary.Harvest.Reason
	item.Proof = summary.Certificate.State
	if item.Proof == "" {
		item.Proof = "not used"
	}
	item.Overall = summary.Status.State
}

// serverItem answers for one server: what it was scanned as, and the QUIC
// (HTTP/3) service it advertised, if that was scanned.
func serverItem(subjects subject.Set, server *netreport.Server) Item {
	item := Item{Service: server.Service}
	item.summarised(subjects.ServerSummary(server))
	item.Answer, item.Reasons = serverAnswer(subjects, server)
	if quic := server.QUICScan; quic != nil {
		answer, reasons := serverAnswer(subjects, quic)
		// "QUIC on UDP port 443", naming the host only when the advert
		// pointed to another one.
		where := "UDP port " + quic.Target.Port.String()
		if quic.Target.Host != server.Target.Host {
			where = quic.Target.Host + " " + where
		}
		// An unanswered QUIC (a blocked UDP port, or a server that
		// wants a host name) says nothing against what TLS answered, so it
		// leaves Answer alone, as programs that read it expect.
		if answer != Unknown {
			item.Answer = combine(item.Answer, answer)
		}
		for i := range item.Reasons {
			item.Reasons[i] = "TLS: " + item.Reasons[i]
		}
		for _, reason := range reasons {
			item.Reasons = append(item.Reasons, "QUIC on "+where+": "+reason)
		}
	}
	return item
}

// serverAnswer says whether one server report's key exchange is ready, and
// why.
func serverAnswer(subjects subject.Set, server *netreport.Server) (string, []string) {
	// The protocols that are subjects answer for themselves.
	for _, s := range subjects.Servers {
		if s.Present(server) {
			answer := s.Readiness(server)
			if len(answer.Reasons) > 0 {
				return answer.Answer, slices.Clone(answer.Reasons)
			}
			return answer.Answer, []string{answer.Why}
		}
	}
	return Unknown, []string{"the report has no results"}
}

// harvestWord is the harvest now word for a key exchange answer, for the
// container images, which have no summary of their own.
func harvestWord(answer string) string {
	switch answer {
	case Yes:
		return judgement.Protected
	case Partly:
		return judgement.PartlyProtected
	case No:
		return judgement.Exposed
	}
	return judgement.Unknown
}

// imageItems are the container images found on one machine.
func imageItems(record results.Record) []Item {
	items := []Item{}
	if record.Host.PQReadiness == nil {
		return items
	}
	for _, image := range record.Host.PQReadiness.Images {
		answer := combine(image.TLS, image.SSH)
		item := Item{Name: image.Name, Site: record.Site, Service: "on " + results.HostLabel(record),
			TLS: image.TLS, SSH: image.SSH, Answer: answer, HarvestNow: harvestWord(answer),
			Reasons: []string{}, Checked: record.SavedAt}
		for _, part := range hostreport.GroupParts(image.Parts) {
			if item.Answer == Yes || part.PostQuantum != Yes {
				item.Reasons = append(item.Reasons, part.Protocol+": "+part.What+": "+part.Why+" ("+part.Path+")"+part.Copies())
			}
		}
		items = append(items, item)
	}
	return items
}

// machineItem turns a host scan's own readiness summary into an item.
func machineItem(subjects subject.Set, answers []subject.MachineAnswer, record results.Record) Item {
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
	item.summarised(hostanswer.Summarise(subjects, readiness))
	if readiness == nil {
		item.Answer, item.Proof = Unknown, Unknown
		item.Reasons = []string{"scanned by an older version of clavesight: run \"clavesight host\" there again"}
		return item
	}
	item.TLS, item.SSH, item.VPN, item.DataAtRest = readiness.TLS, readiness.SSH, readiness.VPN, readiness.DataAtRest
	counted := []string{}
	for _, own := range subjects.HarvestNowAnswers() {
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
				reason += " [" + record.Host.Running.NoUser() + hostreport.LinkedPhrase + part.UsedBy + "]"
			case hostreport.UseNotSeen:
				reason += " [on disk, " + record.Host.Running.Idle() + "]"
			}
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
