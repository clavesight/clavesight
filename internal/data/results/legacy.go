package results

// This file reads what earlier releases saved in places of its own, and puts
// it where this version looks. It is the only place that knows the older
// layouts. A record of the current format needs none of it.

import (
	"encoding/json"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/util/emptylists"
)

// convert brings a record of an earlier format up to date. line is the record
// as it was saved.
func convert(record *Record, line []byte) {
	if record.Server != nil {
		var saved struct {
			Server legacyServer `json:"server_report"`
		}
		_ = json.Unmarshal(line, &saved) // as for a host, below
		if record.Server.MSSQLStrict == nil {
			record.Server.MSSQLStrict = saved.Server.TLSStrict
		}
		convertServer(record.Server)
	}
	if client := record.Client; client != nil && client.Introduced == "" && client.SSH != nil {
		client.Introduced = client.SSH.ClientBanner
	}
	if record.Host != nil {
		var saved struct {
			Host legacyHost `json:"host_report"`
		}
		// The line was read once already, so a mistake here is only an older
		// field of an unexpected type, which is left out.
		_ = json.Unmarshal(line, &saved)
		saved.Host.convert(record.Host)
	}
	emptylists.Fill(record)
}

// legacyServer has the fields of a server's report that have since gone.
type legacyServer struct {
	// TLSStrict is the report on SQL Server's "strict" encryption, now
	// MSSQLStrict (up to format 3).
	TLSStrict *tlsreport.Report `json:"tls_strict"`
}

// convertServer says how a server was reached and the name it was asked for,
// for a record that does not.
// TLS inside OpenVPN is the one protocol that can be over either, and those
// records named UDP only in the service's name.
func convertServer(server *netreport.Server) {
	for ; server != nil; server = server.RedirectScan {
		server.NoteName()
		if server.Target.Transport == "" {
			server.Target.Transport = server.Transport()
			if strings.HasPrefix(server.Service, "OpenVPN over UDP") {
				server.Target.Transport = netreport.TransportUDP
			}
		}
		if quic := server.QUICScan; quic != nil {
			convertServer(quic)
			quic.Service = netreport.HTTP3Service
		}
	}
}

// legacyHost has the fields of a machine's report that have since gone.
//
// Up to v0.4.0 it held Clavesight's answers and not always the facts they
// came from. Where the facts are missing the answers are all there is, so
// they are kept; otherwise they are worked out again (readiness.AssessSaved).
type legacyHost struct {
	PQReadiness  *legacyReadiness `json:"pq_readiness"`
	Certificates []legacyAnswer   `json:"certificates"`
	VPN          struct {
		IPsec     []legacyAnswer `json:"ipsec"`
		WireGuard []legacyAnswer `json:"wireguard"`
	} `json:"vpn"`

	legacySoftware // legacysoftware.go
}

// legacyAnswer is the answer that a certificate, connection or tunnel had
// beside its facts.
type legacyAnswer struct {
	PostQuantum string `json:"post_quantum"`
	Why         string `json:"why"`
}

// legacyReadiness is a machine's or an image's readiness, with one field for
// each answer.
type legacyReadiness struct {
	Name         string            `json:"name"` // an image's
	TLS          string            `json:"tls"`
	SSH          string            `json:"ssh"`
	VPN          string            `json:"vpn"`
	Disk         string            `json:"data_at_rest"`
	Certificates string            `json:"certificates"`
	Parts        []legacyPart      `json:"parts"`
	Images       []legacyReadiness `json:"images"`
}

// legacyPart is a part whose users were one sentence.
type legacyPart struct {
	hostreport.PQPart
	Protocol string `json:"protocol"`
	UsedBy   string `json:"used_by"`
}

func (l *legacyHost) convert(host *hostreport.Report) {
	l.legacySoftware.convert(host)
	if l.PQReadiness != nil {
		answers, parts := l.PQReadiness.convert()
		host.PQReadiness = &hostreport.PQReadiness{Answers: answers, Parts: parts}
		for _, image := range l.PQReadiness.Images {
			answers, parts := image.convert()
			host.PQReadiness.Images = append(host.PQReadiness.Images, hostreport.ImageReadiness{Name: image.Name, Answers: answers, Parts: parts})
		}
	}
	// Each list was read from the same JSON as the report's own, so they should
	// be the same length; a damaged file must not stop the program if not.
	for i, c := range l.Certificates[:min(len(l.Certificates), len(host.Certificates))] {
		host.Certificates[i].PostQuantum, host.Certificates[i].Why = c.PostQuantum, c.Why
	}
	if host.VPN != nil {
		for i, c := range l.VPN.IPsec[:min(len(l.VPN.IPsec), len(host.VPN.IPsec))] {
			host.VPN.IPsec[i].PostQuantum, host.VPN.IPsec[i].Why = c.PostQuantum, c.Why
		}
		for i, t := range l.VPN.WireGuard[:min(len(l.VPN.WireGuard), len(host.VPN.WireGuard))] {
			host.VPN.WireGuard[i].PostQuantum, host.VPN.WireGuard[i].Why = t.PostQuantum, t.Why
		}
	}
}

func (l *legacyReadiness) convert() (hostreport.Answers, []hostreport.PQPart) {
	answers := hostreport.Answers{}
	for _, saved := range [][2]string{
		{hostreport.AnswerTLS, l.TLS}, {hostreport.AnswerSSH, l.SSH}, {hostreport.AnswerVPN, l.VPN},
		{hostreport.AnswerDisk, l.Disk}, {hostreport.AnswerCertificate, l.Certificates},
	} {
		answer := saved[1]
		if answer == "none found" { // what v0.1.0 and v0.2.0 wrote for "none"
			answer = hostreport.ReadyNone
		}
		if answer != "" {
			answers = append(answers, hostreport.NewAnswers(saved[0], answer)...)
		}
	}
	parts := []hostreport.PQPart{}
	for _, part := range l.Parts {
		part.PQPart.Protocol = part.Protocol
		// The sentence was cut short ("nginx, sshd and 21 more"), so it
		// cannot be made into a list again. It is kept whole, as one entry.
		if part.UsedBy != "" {
			part.Programs = []string{part.UsedBy}
		}
		parts = append(parts, part.PQPart)
	}
	return answers, parts
}
