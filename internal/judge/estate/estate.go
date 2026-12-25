// Package estate builds the post-quantum readiness report of a whole
// environment from a results file: which servers, clients and machines are
// not ready, why, and which server runs on which machine.
//
// Each item has the three answers that head its own report (Summary): its key
// exchange (whether ML-KEM, or sntrup761 for SSH, is used where it can be); its
// certificate or host key; and the two together, overall. They come from the
// same code as the report's (subject.Set and package hostanswer), so the two
// cannot disagree. Item.Answer keeps the older, narrower question, "can
// post-quantum key exchange be used?", for programs that read the JSON. All
// of it is worked out from the facts in the reports. The security policy's
// verdicts play no part, but the algorithms it does not trust do not count
// (judgement.Trust).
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
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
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

	// DoNotTrust is what the policy file says not to trust, which the answers
	// follow; empty for Clavesight's own standard. Trust is the same for the
	// writers.
	DoNotTrust []policyinfo.Untrusted `json:"do_not_trust"`
	Trust      judgement.Trust        `json:"-"`

	// Policy is the one the answers follow, nil if nothing was judged.
	Policy *policyinfo.Info `json:"policy,omitempty"`

	// Answers describes the answers of their own that a machine can have,
	// in the order the reports show them.
	Answers []subject.MachineAnswer `json:"-"`

	// Proof describes those about its certificates and keys.
	Proof []subject.MachineAnswer `json:"-"`
}

// KeyExchange, Proof and Overall are the words of the three summary lines,
// without their reasons: "PQ with fallback", "Classical", "Ready".
func (item Item) KeyExchange() string { return item.Summary.KeyExchange.State }
func (item Item) Overall() string     { return item.Summary.Status.State }

// Proof is "Not used" for a protocol with no certificates or keys, and "" for
// a container image, which has no such line.
func (item Item) Proof() string {
	if item.Summary.Certificate.State == "" && item.Overall() != "" {
		return "Not used"
	}
	return item.Summary.Certificate.State
}

// KeyExchangeReason is the reason the summary gives for KeyExchange.
func (item Item) KeyExchangeReason() string { return item.Summary.KeyExchange.Reason }

// AnswerFor is a machine's answer for a topic (hostreport.AnswerVPN), "" if it
// has none.
func (item Item) AnswerFor(id string) string { return item.Answers.Of(id) }

// Item is one server, machine or client.
type Item struct {
	Name    string `json:"name"`
	Site    string `json:"site,omitempty"`
	Service string `json:"service"` // for a machine, its operating system
	Answer  string `json:"answer"`  // Yes, Partly, No, Unknown or None

	// Summary is the three lines that head the item's own report. A
	// container image has the first only, as it has no report of its own.
	Summary judgement.Summary `json:"summary"`

	// RecordID is the saved result the item was made from, "" if that has
	// none (one from v0.5.0 or earlier). A container image has its machine's.
	RecordID string `json:"record_id"`

	// Record is the saved result the item was made from, so that its full
	// report can follow the overview. A server that redirected, or that
	// advertised HTTP/3, has two items with one Record: inside marks the one
	// whose scan is inside the other's. A container image has none.
	Record *results.Record `json:"-"`
	inside bool

	// Answers are a machine's or an image's answers, topic by topic. Those
	// with HarvestNow make up Answer; the others (encrypted disks, the
	// machine's certificates) are shown beside it.
	Answers hostreport.Answers `json:"answers"`

	// Reasons say why Answer is what it is. For a machine they are the
	// parts that are not ready (or all of them, if it is ready).
	Reasons []string `json:"reasons"`

	// RunsOn names the machine a server or client is on, with that
	// machine's Answer and KeyExchange; NotLinked says why it could not be
	// told.
	RunsOn            string `json:"runs_on,omitempty"`
	RunsOnAnswer      string `json:"runs_on_answer,omitempty"`
	RunsOnKeyExchange string `json:"runs_on_key_exchange,omitempty"`
	NotLinked         string `json:"not_linked,omitempty"`

	// CertificateLines are one line for each of the machine's own
	// certificates, with the service that uses it, and two for each SSH
	// server: its host keys and the login keys it accepts. They
	// never change Answer (a certificate's signature matters when a quantum
	// computer can break it, not for traffic recorded today).
	CertificateLines []string `json:"certificate_lines"`

	// TPM is a machine's security chip, for information only.
	TPM string `json:"tpm,omitempty"`

	// Serves lists the servers found to run on a machine.
	Serves []string `json:"serves"`

	Checked time.Time `json:"checked"` // when it was scanned
}

// Reports gives one item for each saved result that has a full report: the
// servers, then the machines, then the clients, in the order of their lines.
// A server that redirected has two lines and one report, and a container
// image is part of its machine's.
func (r *Report) Reports() []Item {
	all := slices.Concat(r.Servers, r.Machines, r.Clients)
	// A report is named after the server that was scanned, not after one whose
	// scan is inside it, whichever comes first.
	main := map[*results.Record]Item{}
	for _, item := range all {
		if _, found := main[item.Record]; !found || !item.inside {
			main[item.Record] = item
		}
	}
	seen := map[*results.Record]bool{}
	items := []Item{}
	for _, item := range all {
		if item.Record != nil && !seen[item.Record] {
			seen[item.Record] = true
			items = append(items, main[item.Record])
		}
	}
	return items
}

// The words of the key exchange and overall lines, worst first, which is how
// the reports list and count them. A server or client has one of
// KeyExchangeWords, and a machine or container image one of MachineWords;
// AllKeyExchangeWords is the two together, for sorting and filtering.
var (
	KeyExchangeWords    = []string{judgement.NoPQ, judgement.EncryptionOptional, judgement.ClassicalPreferred, judgement.Unknown, judgement.PQWithFallback, judgement.PQOnly}
	MachineWords        = []string{judgement.NoPQ, judgement.PQInSome, judgement.Unknown, judgement.PQInAll}
	AllKeyExchangeWords = []string{judgement.NoPQ, judgement.EncryptionOptional, judgement.ClassicalPreferred, judgement.PQInSome, judgement.Unknown,
		judgement.PQWithFallback, judgement.PQInAll, judgement.PQOnly}
	OverallWords = []string{judgement.KeyExchangeNotReady, judgement.Unknown, judgement.CertificateNotReady, judgement.Ready}
)

// CountWords counts the items with each of the words (KeyExchangeWords or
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

// KeyExchangeOf and OverallOf are CountWords' ways of picking a word.
func KeyExchangeOf(item Item) string { return item.KeyExchange() }
func OverallOf(item Item) string     { return item.Overall() }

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

// trustOf is what the records were judged with, which is the same for all:
// one policy judges them (package judge).
func trustOf(servers, clients, hosts []results.Record) judgement.Trust {
	for _, record := range slices.Concat(servers, clients, hosts) {
		switch {
		case record.Server != nil:
			return record.Server.Trust
		case record.Client != nil:
			return record.Client.Trust
		case record.Host != nil:
			return record.Host.Trust
		}
	}
	return judgement.Trust{}
}

// policyOf is the policy that judged the records, for the same reason. A record
// that was not judged has none.
func policyOf(servers, clients, hosts []results.Record) *policyinfo.Info {
	for _, record := range slices.Concat(servers, clients, hosts) {
		switch {
		case record.Server != nil && record.Server.Verdicts != nil:
			return record.Server.Verdicts.Policy
		case record.Client != nil && record.Client.Verdicts != nil:
			return record.Client.Verdicts.Policy
		case record.Host != nil && record.Host.Verdicts != nil:
			return record.Host.Verdicts.Policy
		}
	}
	return nil
}

// Build makes the report from the newest records (results.Latest).
func Build(subjects subject.Set, servers, clients, hosts []results.Record, failed []string, source string) *Report {
	report := &Report{
		Source:     source,
		Made:       time.Now().UTC().Truncate(time.Second),
		Servers:    []Item{},
		Machines:   []Item{},
		Clients:    []Item{},
		Images:     []Item{},
		NotScanned: append([]string{}, failed...),
		Answers:    subjects.MachineAnswers(),
		Proof:      subjects.ProofAnswers(),
	}

	report.Trust = trustOf(servers, clients, hosts)
	report.Policy = policyOf(servers, clients, hosts)
	report.DoNotTrust = report.Trust.DoNotTrust()

	// The machines first, so servers can be linked to them.
	machines := map[string]*Item{} // by results.HostKey
	for _, record := range hosts {
		item := machineItem(subjects, report.Answers, record)
		saved := record
		item.Record, item.RecordID = &saved, record.RecordID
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
		item.RunsOn, item.RunsOnAnswer, item.RunsOnKeyExchange = machine.Name, machine.Answer, machine.KeyExchange()
		if isServer {
			machine.Serves = append(machine.Serves, item.Name)
		}
	}

	alone, advertised := quicScans(servers)
	for _, record := range servers {
		// A server that redirected to another (--follow-redirects) has the
		// other's scan inside its report, and a web server that of the HTTP/3
		// (QUIC) service it advertises. Each gets its own line, so the
		// readiness report shows which of them needs work.
		saved := record
		add := func(name string, server *netreport.Server) {
			item := serverItem(subjects, server)
			item.Name, item.Site, item.Checked, item.Record, item.RecordID = name, record.Site, record.SavedAt, &saved, record.RecordID
			item.inside = server != record.Server
			target := server.Target
			local := results.IsLocal(target.Host) || results.IsLocal(target.IPAddress)
			link(&item, record, target.IPAddress, local, true)
			report.Servers = append(report.Servers, item)
		}
		if advertised[results.ServerKey(record)].After(record.SavedAt) {
			continue // scanned again since, with the web server that advertises it
		}
		name := results.ServerLabel(record)
		for server := record.Server; server != nil; server = server.RedirectScan {
			add(name, server)
			holder := record
			holder.Server = server
			if quic, found := results.HTTP3Record(holder); found {
				if at, both := alone[results.ServerKey(quic)]; !both || record.SavedAt.After(at) {
					add(results.ServerLabel(quic), quic.Server)
				}
			}
			if next := server.RedirectScan; next != nil {
				name = results.HostAndPort(next.Target) + " (redirected from " + results.ServerLabel(record) + ")"
			}
		}
	}

	for _, record := range clients {
		item := clientItem(subjects, record.Client)
		saved := record
		item.Name, item.Site, item.Checked, item.Record, item.RecordID = results.ClientLabel(record), record.Site, record.SavedAt, &saved, record.RecordID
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

// worstFirst sorts by key exchange, then overall (in the order of
// AllKeyExchangeWords and OverallWords), then by name.
func worstFirst(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if x, y := slices.Index(AllKeyExchangeWords, a.KeyExchange()), slices.Index(AllKeyExchangeWords, b.KeyExchange()); x != y {
			return x < y
		}
		if x, y := slices.Index(OverallWords, a.Overall()), slices.Index(OverallWords, b.Overall()); x != y {
			return x < y
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
}

// quicScans gives, for each QUIC service in the records (by results.ServerKey),
// when it was last scanned: alone, and as the HTTP/3 service that a web server
// advertises. A list made by nmap-to-list can lead to both. They are one
// service, so the newest gets the line, or the one scanned alone if they are of
// the same time.
func quicScans(servers []results.Record) (alone, advertised map[string]time.Time) {
	alone, advertised = map[string]time.Time{}, map[string]time.Time{}
	note := func(newest map[string]time.Time, record results.Record) {
		key := results.ServerKey(record)
		if at, found := newest[key]; !found || record.SavedAt.After(at) {
			newest[key] = record.SavedAt
		}
	}
	for _, record := range servers {
		if record.Server.Protocol == netreport.ProtocolQUIC {
			note(alone, record)
		}
		for holder := record; holder.Server != nil; holder.Server = holder.Server.RedirectScan {
			if quic, found := results.HTTP3Record(holder); found {
				note(advertised, quic)
			}
		}
	}
	return alone, advertised
}

// serverItem answers for one service of a server.
func serverItem(subjects subject.Set, server *netreport.Server) Item {
	item := Item{Service: server.Service, Summary: subjects.ServerSummary(server)}
	item.Answer, item.Reasons = serverAnswer(subjects, server)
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

// imageItems are the container images found on one machine.
func imageItems(record results.Record) []Item {
	items := []Item{}
	if record.Host.PQReadiness == nil {
		return items
	}
	for _, image := range record.Host.PQReadiness.Images {
		answer := combine(image.Answers.Of(hostreport.AnswerTLS), image.Answers.Of(hostreport.AnswerSSH))
		item := Item{Name: image.Name, Site: record.Site, Service: "on " + results.HostLabel(record),
			Answers: image.Answers, Answer: answer, Summary: judgement.Summary{KeyExchange: judgement.Line{State: hostanswer.Word(answer)}}, RecordID: record.RecordID,
			Reasons: []string{}, Checked: record.SavedAt}
		for _, part := range hostreport.GroupParts(image.Parts) {
			if item.Answer == Yes || part.PostQuantum != Yes {
				item.Reasons = append(item.Reasons, part.Protocol+": "+part.Title()+": "+part.Why+" ("+part.Path+")"+part.Copies())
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
	item.Summary = hostanswer.Summarise(subjects, record.Host.Trust, readiness)
	if readiness == nil {
		item.Answer, item.Summary.Certificate.State = Unknown, Unknown
		item.Reasons = []string{"scanned by an older version of clavesight: run \"clavesight host\" there again"}
		return item
	}
	item.Answers = readiness.Answers
	counted := []string{}
	for _, own := range subjects.HarvestNowAnswers() {
		counted = append(counted, readiness.Answer(own.Protocol))
	}
	beside := map[string]bool{} // answers shown but not counted
	for _, own := range answers {
		if !own.HarvestNow {
			beside[own.Protocol] = true
		}
	}
	item.Answer = combine(counted...)

	// What is in use first, listening before the rest; unused finds last.
	rank := map[string]int{hostreport.UseListening: 0, hostreport.UseRunning: 1, hostreport.UseLinked: 2, hostreport.UseSetToStart: 2, "": 3, hostreport.UseNotSeen: 4, hostreport.UseSwitchedOff: 5}
	parts := slices.Clone(readiness.Parts)
	sort.SliceStable(parts, func(i, j int) bool { return rank[parts[i].Use] < rank[parts[j].Use] })

	proof := map[string]bool{} // certificates and SSH keys, listed on their own
	for _, own := range subjects.ProofAnswers() {
		proof[own.Protocol] = true
	}
	for _, part := range parts {
		if proof[part.Protocol] {
			item.CertificateLines = append(item.CertificateLines, certificateLine(record.Host.Running, part))
		}
	}
	for _, part := range hostreport.GroupParts(parts) {
		if proof[part.Protocol] {
			continue
		}
		if (item.Answer == Yes && !beside[part.Protocol]) || part.PostQuantum != Yes {
			reason := part.Protocol + ": " + part.Title() + ": " + part.Why
			if part.Path != "" {
				reason += " (" + part.Path + ")" + part.Copies()
			}
			if part.In != "" {
				reason += " in " + part.In
			}
			switch part.Use {
			case hostreport.UseListening, hostreport.UseRunning:
				reason += " [in use: " + part.UsedBy() + "]"
			case hostreport.UseLinked:
				reason += " [" + record.Host.Running.NoUser() + hostreport.LinkedPhrase + part.UsedBy() + "]"
			case hostreport.UseSetToStart, hostreport.UseSwitchedOff:
				reason += " [" + record.Host.Running.IdleServer(part.Use) + "]"
			case hostreport.UseNotSeen:
				reason += " [on disk, " + record.Host.Running.Idle() + "]"
			}
			item.Reasons = append(item.Reasons, reason)
		}
	}
	return item
}

// certificateLine is one machine certificate, or an SSH server's keys, as a line: what it is, the
// answer for its key and chain, and the service using it.
func certificateLine(running *hostreport.RunningPrograms, part hostreport.PQPart) string {
	line := part.Title() + ": " + part.PostQuantum + " (" + part.Why + ")"
	switch part.Use {
	case hostreport.UseListening, hostreport.UseRunning:
		line += " [used by " + part.UsedBy() + ", running]"
	case hostreport.UseSetToStart, hostreport.UseSwitchedOff:
		line += " [" + running.IdleServer(part.Use) + "]"
	case hostreport.UseNotSeen:
		line += " [named by " + part.UsedBy() + ", not running]"
	default:
		if part.UsedBy() != "" {
			line += " [named by " + part.UsedBy() + "]"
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
