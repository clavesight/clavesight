// Package openssh is the OpenSSH settings subjects (see package subject):
// what the machine's own OpenSSH server (sshd_config, host keys and
// certificates, the keys that can log in) and client (ssh_config) allow,
// and whether each offers a post-quantum key exchange.
//
// Reading them is package collectors/openssh. This file judges the client's settings,
// draws the CLIENT SETTINGS section of the report and adds its CBOM component;
// server_subject.go does the same for the server. The readiness parts are in
// client_readiness.go and server_readiness.go, and readiness.go judges a key exchange
// list for both. Both programs in images and containers are in containers.go.
package openssh

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// ClientName is the client subject's name.
const ClientName = "openssh-client"

// Client is the machine's OpenSSH client as a subject. It holds nothing.
type Client struct{}

var (
	_ subject.Host    = Client{}
	_ subject.Stacked = Client{}
	_ subject.Pathed  = Client{}
	_ subject.Showing = Client{}
	_ subject.Tabled  = Client{}
)

func (Client) Name() string { return ClientName }

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Client) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, c := range report.SSHClients {
		paths = append(paths, c.Path)
	}
	return paths
}

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Client) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"SSH host certificate authority key in "},
		Contains: []string{" allows SSH client key exchange: ", " allows SSH client cipher: ", " allows SSH client MAC: ",
			" allows SSH client host key algorithm: ", " allows SSH client login key algorithm: ", " allows SSH client certificate authority algorithm: "}}
}

// ReadinessAnswer is empty: the client's part counts towards the SSH
// answer, which is worked out with the libraries' (see subject.Stacked).
func (Client) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Client) Present(report *hostreport.Report) bool { return len(report.SSHClients) > 0 }

// Readiness gives no parts: see Stacks.
func (Client) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives the readiness of each client whose settings were read.
func (Client) Stacks(report *hostreport.Report) []subject.StackPart {
	return subject.Settings(clientParts(report))
}

// Judge classifies OpenSSH itself (by what its readiness part found), the
// key exchanges, ciphers and MACs its ssh_config allows, and the
// certificate authorities its known hosts file trusts.
func (Client) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.SSHClients {
		client := &report.SSHClients[i]
		if primitives := primitivesOf(report, client.Path, catalogue.SSHClientPQ, catalogue.SSHClientNoPQ); len(primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, "OpenSSH client", primitives)
			f.Judge(opensshreport.PartOpenSSHClient, client.Path, verdict)
			f.NoteItem(opensshreport.ClientItem(*client), verdict)
		}
	}
	for _, client := range report.SSHClients {
		// The client's order decides which method is used.
		fallback := subject.FallbackInOrder(c, subject.ProtocolSSH, subject.SettingExchanges(client.KeyExchange))
		for i := range client.KeyExchange {
			algorithm := &client.KeyExchange[i]
			verdict := fallback.Classify(c, subject.ProtocolSSH, subject.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			f.Judge(opensshreport.PartSSHClientKex, algorithm.Name, verdict)
			f.Note(client.KexSetIn+" allows SSH client key exchange", algorithm.Name, verdict)
		}
		judgeSignatures(c, f, "SSH client", client.SignatureSettings)
		judgeSymmetric(c, f, "SSH client", cipherUse(c, client.MACsSetting, client.Unreadable, client.MACs), client.CiphersSetIn, opensshreport.PartSSHCipher, client.Ciphers, client.MACsSetIn, opensshreport.PartSSHMAC, client.MACs)
	}
	for _, client := range report.SSHClients {
		for i := range client.HostAuthorities {
			key := &client.HostAuthorities[i]
			if key.Note != "" {
				continue
			}
			name := certinfo.KeyText(key.Kind, int(key.Bits), key.Curve)
			verdict := c.ClassifyAs(subject.ProtocolSSH, subject.UseCertificateAuthorityRoot, name, key.Algorithm.Primitives)
			f.Judge(opensshreport.PartHostCA, opensshreport.AuthorityItem(key.File, name), verdict)
			f.Note("SSH host certificate authority key in "+key.File, name, verdict)
		}
	}
}

// primitivesOf gives the policy's rule name for the server or client whose
// settings are at path, from its readiness answer: pq when it
// uses a post-quantum key exchange, noPQ when it does not, and none when
// that is not known (then it is not classified). One that uses only key
// exchanges the policy file does not trust is judged by those, so that the
// verdict says which.
func primitivesOf(report *hostreport.Report, path, pq, noPQ string) []string {
	return primitivesOfItem(report, path, "", pq, noPQ)
}

// primitivesOfItem is primitivesOf for a path that is in a container, which item names.
func primitivesOfItem(report *hostreport.Report, path, item, pq, noPQ string) []string {
	if report.PQReadiness == nil {
		return nil
	}
	for _, part := range report.PQReadiness.Parts {
		if part.Protocol != hostreport.AnswerSSH || part.Path != path || part.Item != item {
			continue
		}
		switch {
		case part.NotTrusted:
			return part.RestsOn
		case part.PostQuantum == hostreport.ReadyYes:
			return []string{pq}
		case part.PostQuantum == hostreport.ReadyNo:
			return []string{noPQ}
		}
	}
	return nil
}

// Draw shows each client's key exchange setting, the ciphers and MACs, the
// authorities it trusts, and the settings that apply only to some hosts.
func (Client) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	d.Heading("CLIENT SETTINGS")
	d.Explain("This section shows how this machine's SSH client is set up: the key exchanges it offers when it connects to a server.")
	for _, client := range report.SSHClients {
		d.Subheading(client.Path)
		setting := client.KexSetting
		switch {
		case client.Unreadable != "":
			setting = "not known: could not read " + client.Unreadable
		case setting == "":
			setting = "not set: ssh's default list applies"
		}
		version := client.Program + " (version not known)"
		if client.Version != "" {
			version = client.Program + " (OpenSSH " + client.Version + ")"
		}
		rows := [][]string{{"Program:", version}, {"KexAlgorithms:", setting}}
		if client.KexSetIn != "" {
			rows = append(rows, []string{"Set in:", client.KexSetIn})
		}
		rows = append(rows, signatureRows(client.SignatureSettings, "`Host` or `Match`")...)
		if text := postQuantumKeys(client.Version, client.WindowsBuild, client.Unreadable, client.SignatureSettings, signatureLists); text != "" {
			rows = append(rows, []string{"Post-quantum keys:", text})
		}
		rows = append(rows, layout.SymmetricSettingRows(client.CiphersSetting, client.CiphersSetIn, client.MACsSetting, client.MACsSetIn, "ssh")...)
		d.Table(4, rows)
		rows = [][]string{}
		for _, a := range client.KeyExchange {
			rows = append(rows, []string{a.Name, d.VerdictCell(v.Of(opensshreport.PartSSHClientKex, a.Name))})
		}
		rows = append(rows, signatureAlgorithmRows(d, v, client.SignatureSettings)...)
		rows = append(rows, layout.SymmetricRows(d, v, opensshreport.PartSSHCipher, client.Ciphers, opensshreport.PartSSHMAC, client.MACs)...)
		if len(rows) > 0 {
			d.Label(4, layout.AlgorithmsLabel(len(client.KeyExchange)+len(ownSignatures(client.SignatureSettings)) > 0))
			d.NamedTable(6, layout.AlgorithmColumns(d), rows)
		}
		layout.AuthorityKeys(d, "Trusted host certificate authorities (@cert-authority):", client.HostAuthorities, v, opensshreport.PartHostCA)
		drawRefusedAuthorities(d, client.SignatureSettings, client.Version, client.HostAuthorities)
		if len(client.UserIncludes) > 0 {
			d.Line(4, "Not read (a user's own files): "+strings.Join(client.UserIncludes, ", "))
		}
		if len(client.Overrides) > 0 {
			d.Label(4, "Only for some hosts:")
			rows = [][]string{}
			for _, o := range client.Overrides {
				rows = append(rows, []string{o.File, o.Condition, o.Value, overrideAnswer(client, o.Value)})
			}
			d.NamedTable(6, []string{"FILE", "CONDITION", "SETTING", "POST-QUANTUM"}, rows)
		}
	}
}

// AddToCBOM adds, for each client, a protocol component pointing at the key
// exchanges, ciphers, MACs and authority keys its own ssh_config allows.
// (Names that come from the crypto policy are added with the policy.)
func (Client) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, client := range report.SSHClients {
		assets := []subject.Asset{}
		for _, kex := range client.KeyExchange {
			assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
		}
		assets = append(assets, signatureAssets(client.SignatureSettings)...)
		assets = append(assets, symmetricAssets(client.Ciphers, client.MACs)...)
		assets = append(assets, authorityAssets(client.HostAuthorities)...)
		if len(assets) == 0 {
			continue
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:        "protocol:ssh-client:" + client.Path,
			Name:       "SSH client (" + client.Path + ")",
			Kind:       "ssh",
			Version:    "2.0",
			Properties: []subject.Property{{Name: "clavesight:source", Value: strings.Join(client.Files, ", ")}},
			Assets:     assets,
		})
	}
}

// symmetricAssets are the ciphers and MACs a setting allows, as the same
// components a network scan of an SSH server gives (the cipher's name is
// part of its reference, so one cipher is one component however many
// settings name it).
func symmetricAssets(ciphers, macs []settingreport.Algorithm) []subject.Asset {
	assets := []subject.Asset{}
	for _, list := range []struct {
		kind string
		role subject.Role
		list []settingreport.Algorithm
	}{
		{"encryption", subject.Encryption, ciphers},
		{"mac", subject.MAC, macs},
	} {
		for _, a := range list.list {
			assets = append(assets, subject.Algorithm{Ref: "algorithm:ssh-" + list.kind + ":" + a.Name,
				Name: a.Name, Role: list.role, Primitives: a.Primitives})
		}
	}
	return assets
}

// Rows is what the SSH clients add to the software tables.
func (c Client) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance: c.compliance(report, v, d),
		Findings:   c.findingsShown(report),
	}
}

// compliance gives the COMPLIANCE cell of each client in the TLS AND SSH SOFTWARE
// table (subject.Tabled).
func (Client) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, client := range report.SSHClients {
		if cell := d.PolicyColumn(v.Of(opensshreport.PartOpenSSHClient, client.Path), nil); cell != "" {
			cells[client.Path] = cell
		}
	}
	return cells
}

// findingsShown are the clients that are rows of the table.
func (Client) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	for _, client := range report.SSHClients {
		items = append(items, opensshreport.ClientItem(client))
	}
	return items
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Client) Section() subject.Section { return subject.SectionSSH }
