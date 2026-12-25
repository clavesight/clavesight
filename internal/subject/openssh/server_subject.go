package openssh

// The OpenSSH server as a subject (see subject.go for the client): what
// sshd_config allows, the host keys and certificates it holds, the
// authorities it trusts and the keys that can log in.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// ServerName is the server subject's name.
const ServerName = "openssh-server"

// quantumReason is the policy's reason for a key that a quantum computer
// would break (policy.QuantumReason; the test checks they match).
const quantumReason = "quantum-vulnerable"

// Server is the machine's OpenSSH server as a subject. It holds nothing.
type Server struct{}

var (
	_ subject.Host    = Server{}
	_ subject.Stacked = Server{}
	_ subject.Pathed  = Server{}
	_ subject.Showing = Server{}
	_ subject.Tabled  = Server{}
)

func (Server) Name() string { return ServerName }

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Server) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, s := range report.SSHServers {
		paths = append(paths, s.Path)
	}
	return paths
}

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Server) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"SSH server host key ", "SSH host certificate ", "SSH user certificate authority key in ", "SSH authorized keys of "},
		Contains: []string{" allows SSH server key exchange: ", " allows SSH server host key algorithm: ",
			" allows SSH server login key algorithm: ", " allows SSH server certificate authority algorithm: ",
			" allows SSH server cipher: ", " allows SSH server MAC: "}}
}

// ReadinessAnswer is about the server's keys (key_readiness.go). Its key exchange
// counts towards the SSH answer, which is worked out with the libraries' (see
// subject.Stacked).
func (Server) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: hostreport.AnswerSSHKeys, Label: "SSH keys", Proof: true}
}

func (Server) Present(report *hostreport.Report) bool { return len(report.SSHServers) > 0 }

// Readiness gives no parts: see Stacks and Conclude.
func (Server) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives the readiness of each server whose settings were read, or
// else, when there is nothing to go on, the crypto policy's or the
// package's answer.
func (Server) Stacks(report *hostreport.Report) []subject.StackPart {
	if parts, ok := serverParts(report); ok {
		return serverStacks(report, parts)
	}
	return subject.Settings(fallbackServerParts(report))
}

// serverStacks adds each server's program, whose use is the server's. An installed
// server counts whether it runs or not (the use only says which), as one command
// starts it.
func serverStacks(report *hostreport.Report, parts []hostreport.PQPart) []subject.StackPart {
	stacks := subject.Settings(parts)
	for i := range stacks {
		for _, server := range report.SSHServers {
			if server.Path != stacks[i].Path {
				continue
			}
			stacks[i].File = server.Program
			switch server.Starts {
			case opensshreport.StartsYes:
				stacks[i].Idle = hostreport.UseSetToStart
			case opensshreport.StartsNo:
				stacks[i].Idle = hostreport.UseSwitchedOff
			default:
				stacks[i].Idle = subject.IdleNotKnown
			}
		}
	}
	return stacks
}

// runningText says whether a server was running during the scan, "" if not known.
func runningText(report *hostreport.Report, readiness *hostreport.PQReadiness, server opensshreport.Server) string {
	if readiness == nil {
		return ""
	}
	i := slices.IndexFunc(readiness.Parts, func(p hostreport.PQPart) bool {
		return p.Protocol == hostreport.AnswerSSH && p.Path == server.Path && p.Item == ""
	})
	if i < 0 {
		return ""
	}
	switch part := readiness.Parts[i]; part.Use {
	case hostreport.UseSetToStart, hostreport.UseSwitchedOff:
		if report.Running != nil && !report.Running.Complete {
			return "not seen (not every program could be looked at)"
		}
		return "no"
	case hostreport.UseRunning:
		return "yes"
	case hostreport.UseListening:
		if !slices.ContainsFunc(part.Programs, func(name string) bool { return strings.HasPrefix(strings.ToLower(name), "sshd") }) {
			return "when somebody connects: " + part.UsedByPrograms() + " listens on " + part.ListeningOn() + " and starts it"
		}
		return "yes, listening on " + part.ListeningOn()
	}
	return ""
}

// Judge classifies what sshd_config allows, the host keys and
// certificates, OpenSSH itself (by what its readiness part found), and the
// authorities and keys it trusts.
func (Server) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.SSHServers {
		server := &report.SSHServers[i]
		if primitives := primitivesOf(report, server.Path, catalogue.SSHServerPQ, catalogue.SSHServerNoPQ); len(primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, "OpenSSH server", primitives)
			f.Judge(opensshreport.PartOpenSSHServer, server.Path, verdict)
			f.NoteItem(opensshreport.ServerItem(*server), verdict)
		}
	}
	for _, server := range report.SSHServers {
		// The client's order decides, not the server's.
		fallback := subject.FallbackIfAny(c, subject.ProtocolSSH, subject.SettingExchanges(server.KeyExchange))
		for i := range server.KeyExchange {
			algorithm := &server.KeyExchange[i]
			verdict := fallback.Classify(c, subject.ProtocolSSH, subject.UseKeyExchange, algorithm.Name, algorithm.Primitives)
			f.Judge(opensshreport.PartSSHDKex, algorithm.Name, verdict)
			f.Note(server.KexSetIn+" allows SSH server key exchange", algorithm.Name, verdict)
		}
		for i := range server.HostKeyAlgorithms {
			algorithm := &server.HostKeyAlgorithms[i]
			verdict := c.ClassifyAs(subject.ProtocolSSH, subject.UseEndEntity, algorithm.Name, algorithm.Primitives)
			f.Judge(opensshreport.PartSSHDHostAlgo, algorithm.Name, verdict)
			f.Note(server.HostKeyAlgorithmsSetIn+" allows SSH server host key algorithm", algorithm.Name, verdict)
		}
		judgeSignatures(c, f, "SSH server", server.SignatureSettings)
		judgeSymmetric(c, f, "SSH server", cipherUse(c, server.MACsSetting, server.Unreadable, server.MACs), server.CiphersSetIn, opensshreport.PartSSHDCipher, server.Ciphers, server.MACsSetIn, opensshreport.PartSSHDMAC, server.MACs)
		for i := range server.HostKeys {
			key := &server.HostKeys[i]
			if key.Type == "" {
				continue
			}
			name := certinfo.KeyText(key.Kind, int(key.Bits), key.Curve)
			verdict := c.ClassifyAs(subject.ProtocolSSH, subject.UseEndEntity, name, key.Algorithm.Primitives)
			f.Judge(opensshreport.PartSSHDHostKey, key.Path, verdict)
			f.Note("SSH server host key "+key.Path, name, verdict)
		}
	}
	// Host certificates: the host key inside is an end-entity key, and the
	// certificate authority's key that signed it is trusted directly by
	// clients, so it is classified as a root.
	for _, server := range report.SSHServers {
		for i := range server.HostCertificates {
			cert := &server.HostCertificates[i]
			if cert.Note != "" {
				continue
			}
			key := certinfo.KeyText(cert.KeyKind, int(cert.Bits), cert.Curve)
			verdict := c.ClassifyAs(subject.ProtocolSSH, subject.UseEndEntity, key, cert.Key.Primitives)
			f.Judge(opensshreport.PartHostCertKey, cert.Path, verdict)
			f.Note("SSH host certificate "+cert.Path+" key", key, verdict)

			authority := certinfo.KeyText(cert.AuthorityKind, int(cert.AuthorityBits), cert.AuthorityCurve)
			verdict = c.ClassifyAs(subject.ProtocolSSH, subject.UseCertificateAuthorityRoot, authority, cert.Authority.Primitives)
			f.Judge(opensshreport.PartHostCertAuthority, cert.Path, verdict)
			f.Note("SSH host certificate "+cert.Path+" authority key", authority, verdict)
		}
	}
	// Authority keys sshd trusts to sign user certificates are roots: users
	// are let in on their strength.
	for _, server := range report.SSHServers {
		for i := range server.UserCAKeys {
			key := &server.UserCAKeys[i]
			if key.Note != "" {
				continue
			}
			name := certinfo.KeyText(key.Kind, int(key.Bits), key.Curve)
			verdict := c.ClassifyAs(subject.ProtocolSSH, subject.UseCertificateAuthorityRoot, name, key.Algorithm.Primitives)
			f.Judge(opensshreport.PartUserCA, opensshreport.AuthorityItem(key.File, name), verdict)
			f.Note("SSH user certificate authority key in "+key.File, name, verdict)
		}
		if server.AuthorizedKeys != nil {
			judgeAuthorizedKeys(server.AuthorizedKeys, c, f)
		}
	}
}

// judgeSymmetric classifies the ciphers and MACs a setting allows. who is
// "SSH server" or "SSH client", for the summary line.
func judgeSymmetric(c subject.Classifier, f subject.Findings, who, use, ciphersSetIn, cipherPart string, ciphers []settingreport.Algorithm, macsSetIn, macPart string, macs []settingreport.Algorithm) {
	for _, list := range []struct {
		use, setIn, what, part string
		algorithms             []settingreport.Algorithm
	}{
		{use, ciphersSetIn, "cipher", cipherPart, ciphers},
		{"", macsSetIn, "MAC", macPart, macs},
	} {
		for i := range list.algorithms {
			algorithm := &list.algorithms[i]
			verdict := c.ClassifyAs(subject.ProtocolSSH, list.use, algorithm.Name, algorithm.Primitives)
			f.Judge(list.part, algorithm.Name, verdict)
			f.Note(list.setIn+" allows "+who+" "+list.what, algorithm.Name, verdict)
		}
	}
}

// hostKeysSentence says what the host keys are for and why they are all
// judged as they are.
const hostKeysSentence = "These prove to a client which server it has reached. RSA, ECDSA and Ed25519 keys are quantum-vulnerable; only a post-quantum type, such as OpenSSH's `ssh-mldsa44-ed25519`, is not."

// addToVerdict adds a reason to a verdict cell: inside its brackets if it
// has them ("non-compliant (RSA: quantum-vulnerable; not offered)"), and in
// new ones if not ("compliant (not offered)").
func addToVerdict(verdict, reason string) string {
	if rest, ok := strings.CutSuffix(verdict, ")"); ok {
		return rest + "; " + reason + ")"
	}
	return verdict + " (" + reason + ")"
}

// cipherUse gives the use to judge the Ciphers under (subject.CipherUse),
// from the MACs setting. When the setting is absent, or only adds to the
// default list or reorders it, the default's hmac-sha1 can be chosen too.
// A "-" setting removes names from the default, and what is left is not
// worked out here.
func cipherUse(c subject.Classifier, setting, unreadable string, macs []settingreport.Algorithm) string {
	if unreadable != "" || strings.HasPrefix(setting, "-") {
		return ""
	}
	if setting == "" || strings.HasPrefix(setting, "+") || strings.HasPrefix(setting, "^") {
		macs = append(slices.Clip(macs), settingreport.Algorithm{Name: weakestDefaultMAC,
			Primitives: sshreport.MACPrimitives(weakestDefaultMAC)})
	}
	verdicts := []judgement.Verdict{}
	for _, mac := range macs {
		verdicts = append(verdicts, c.ClassifyAs(subject.ProtocolSSH, "", mac.Name, mac.Primitives))
	}
	return subject.CipherUse(verdicts)
}

// weakestDefaultMAC is the weakest MAC in OpenSSH's default list, for
// servers and clients alike.
const weakestDefaultMAC = "hmac-sha1"

// judgeAuthorizedKeys classifies the keys that can log in: each kind, each
// certificate authority, and of the keys listed by user those that are poor
// (see isPoorKey), which alone get a verdict and a finding.
func judgeAuthorizedKeys(a *opensshreport.AuthorizedKeys, c subject.Classifier, f subject.HostFindings) {
	judge := func(use, algorithm string, bits int, curve string) judgement.Verdict {
		return c.ClassifyAs(subject.ProtocolSSH, use, certinfo.KeyText(algorithm, bits, curve),
			certinfo.KeyPrimitives(algorithm, bits, curve))
	}
	for i := range a.Kinds {
		kind := &a.Kinds[i]
		verdict := judge(subject.UseEndEntity, kind.Algorithm, int(kind.Bits), kind.Curve)
		f.Judge(opensshreport.PartAuthorizedKind, kind.Key, verdict)
	}
	for _, k := range a.ByUser() {
		verdict := judge(subject.UseEndEntity, k.Algorithm, int(k.Bits), k.Curve)
		if !isPoorKey(verdict) {
			continue
		}
		f.Judge(opensshreport.PartPoorAuthorized, k.Key, verdict)
		f.NoteAbout("SSH authorized keys of "+k.User+" in "+k.File, "key "+k.Key, verdict)
	}
	for i := range a.Authorities {
		k := &a.Authorities[i]
		verdict := judge(subject.UseCertificateAuthorityRoot, k.Algorithm, int(k.Bits), k.Curve)
		f.Judge(opensshreport.PartAuthorizedAuthority, k.Key, verdict)
		f.NoteAbout("SSH authorized keys of "+k.User+" in "+k.File, "certificate authority key "+k.Key, verdict)
	}
}

// isPoorKey says whether a key's verdict rejects it for a reason other
// than being quantum-vulnerable: a reason of the policy's own ("RSA key
// too small", "deprecated"), or a kind of key the policy does not know.
func isPoorKey(verdict judgement.Verdict) bool {
	switch verdict.Classification {
	case judgement.NotCovered:
		return true
	case judgement.NonCompliant:
	default:
		return false
	}
	return slices.ContainsFunc(verdict.Reasons, func(reason judgement.Reason) bool { return reason.Text != quantumReason })
}

// Draw shows each server's key exchange setting, host keys, trusted
// authorities, the keys that can log in and the host certificates.
func (Server) Draw(report *hostreport.Report, v *judgement.Report, readiness *hostreport.PQReadiness, d subject.Drawing) {
	d.Heading("SERVER SETTINGS")
	d.Explain("This section shows how this machine's SSH server is set up: the key exchanges it offers, and the host keys that prove its identity.")
	for _, server := range report.SSHServers {
		d.Subheading(server.Path)
		setting, setIn := server.KexSetting, server.KexSetIn
		switch {
		case server.Unreadable != "":
			setting = "not known: could not read " + server.Unreadable
		case setting == "":
			setting = "not set: sshd's default list applies"
		}
		rows := [][]string{}
		if server.Program != "" {
			rows = append(rows, []string{"Program:", versionedProgram(server)})
		}
		if text := runningText(report, readiness, server); text != "" {
			rows = append(rows, []string{"Running:", text})
		}
		switch server.Starts {
		case opensshreport.StartsYes:
			rows = append(rows, []string{"Starts:", "with the machine, or when somebody connects"})
		case opensshreport.StartsNo:
			rows = append(rows, []string{"Starts:", "not by itself"})
		}
		rows = append(rows, []string{"KexAlgorithms:", setting})
		if setIn != "" {
			rows = append(rows, []string{"Set in:", setIn})
		}
		hostSetting := server.HostKeyAlgorithmsSetting
		switch {
		case server.HostKeysUnreadable != "" && hostSetting == "":
			hostSetting = "not known: could not read " + server.HostKeysUnreadable
		case hostSetting == "":
			hostSetting = "not set: sshd's default applies"
		}
		rows = append(rows, []string{"HostKeyAlgorithms:", hostSetting})
		if server.HostKeyAlgorithmsSetIn != "" {
			rows = append(rows, []string{"Set in:", server.HostKeyAlgorithmsSetIn})
		}
		rows = append(rows, loginKeyRows(server)...)
		lists := signatureLists
		if server.LoginKeysRefusedBy() != "" {
			lists = []string{hostKeyList} // the others are about login keys
		}
		rows = append(rows, signatureRows(server.SignatureSettings, "`Match`")...)
		if text := postQuantumKeys(server.Version, server.WindowsBuild, server.HostKeysUnreadable, serverSignatureSettings(server), lists); text != "" {
			rows = append(rows, []string{"Post-quantum keys:", text})
		}
		rows = append(rows, layout.SymmetricSettingRows(server.CiphersSetting, server.CiphersSetIn, server.MACsSetting, server.MACsSetIn, "sshd")...)
		d.Table(4, rows)
		rows = [][]string{}
		for _, a := range server.KeyExchange {
			rows = append(rows, []string{a.Name, d.VerdictCell(v.Of(opensshreport.PartSSHDKex, a.Name))})
		}
		for _, a := range server.HostKeyAlgorithms {
			rows = append(rows, []string{a.Name + " (host key algorithm)", d.VerdictCell(v.Of(opensshreport.PartSSHDHostAlgo, a.Name))})
		}
		rows = append(rows, signatureAlgorithmRows(d, v, server.SignatureSettings)...)
		rows = append(rows, layout.SymmetricRows(d, v, opensshreport.PartSSHDCipher, server.Ciphers, opensshreport.PartSSHDMAC, server.MACs)...)
		if len(rows) > 0 {
			d.Label(4, layout.AlgorithmsLabel(len(server.KeyExchange)+len(server.HostKeyAlgorithms)+len(ownSignatures(server.SignatureSettings)) > 0))
			d.NamedTable(6, layout.AlgorithmColumns(d), rows)
		}

		// The host keys themselves.
		rows = [][]string{}
		for _, key := range server.HostKeys {
			if key.Note != "" {
				rows = append(rows, []string{key.Path, key.Note})
				continue
			}
			verdict := d.VerdictCell(v.Of(opensshreport.PartSSHDHostKey, key.Path))
			switch {
			case key.NotOffered:
				verdict = addToVerdict(verdict, "not offered, because `HostKeyAlgorithms` leaves it out")
			case tooShort(server.SignatureSettings, key.Kind, int(key.Bits), true):
				verdict = addToVerdict(verdict, tooShortReason("not offered"))
			}
			rows = append(rows, []string{key.Path, certinfo.KeyText(key.Kind, int(key.Bits), key.Curve), verdict, key.SHA256Fingerprint})
		}
		// What the list is, and what it lacks, is said above it, to be read
		// before it.
		if len(rows) > 0 || server.HostKeysUnreadable != "" {
			d.Subheading(partTitle(report, server, "Host keys"))
		}
		if len(rows) > 0 {
			d.NoteAt(4, hostKeysSentence)
		}
		if server.HostKeysUnreadable != "" {
			d.NoteAt(4, "Host keys may be incomplete: could not read "+server.HostKeysUnreadable+".")
		}
		if len(rows) > 0 {
			d.NamedTable(4, []string{"FILE", "KEY", d.VerdictColumn(), "FINGERPRINT"}, rows)
		}

		drawHostCertificates(d, v, report, server)
		if len(server.UserCAKeys) > 0 {
			d.Subheading(partTitle(report, server, "Trusted user certificate authorities (TrustedUserCAKeys)"))
			layout.AuthorityKeys(d, "", server.UserCAKeys, v, opensshreport.PartUserCA)
			if setting := server.LoginKeysRefusedBy(); setting != "" {
				d.NoteAt(4, "Certificates signed by these keys are not accepted, because of "+setting+".")
			}
			drawRefusedAuthorities(d, server.SignatureSettings, server.Version, server.UserCAKeys)
		}
		drawAuthorizedKeys(d, report, server, v)
	}
}

// partTitle is the heading of a part of a server's settings. With more than
// one server the file is named, so that a reader knows whose host keys or
// authorized keys they are.
func partTitle(report *hostreport.Report, server opensshreport.Server, name string) string {
	if len(report.SSHServers) > 1 {
		return name + " (" + server.Path + ")"
	}
	return name
}

// drawHostCertificates shows the certificates the HostCertificate lines name.
func drawHostCertificates(d subject.Drawing, v *judgement.Report, report *hostreport.Report, server opensshreport.Server) {
	if len(server.HostCertificates) == 0 {
		return
	}
	d.Subheading(partTitle(report, server, "Host certificates (HostCertificate)"))
	for _, cert := range server.HostCertificates {
		if cert.Note != "" {
			d.Line(4, fmt.Sprintf("Host certificate %s: %s", cert.Path, cert.Note))
			continue
		}
		valid := cert.ValidAfter + " to " + cert.ValidBefore
		if cert.Expired {
			valid += " (expired)"
		}
		d.Label(4, cert.Path)
		d.Table(6, [][]string{
			{"Key:", certinfo.KeyText(cert.KeyKind, int(cert.Bits), cert.Curve) + d.VerdictSuffix(v.Of(opensshreport.PartHostCertKey, cert.Path))},
			{"Certificate ID:", cert.KeyID},
			{"Valid for names:", d.NoneIfEmpty(strings.Join(cert.Principals, ", "))},
			{"Valid:", valid},
			{"Signed by key:", certinfo.KeyText(cert.AuthorityKind, int(cert.AuthorityBits), cert.AuthorityCurve) + ", " + cert.AuthoritySHA256 +
				d.VerdictSuffix(v.Of(opensshreport.PartHostCertAuthority, cert.Path))},
		})
	}
}

// versionedProgram is the sshd program with its version, if known.
func versionedProgram(server opensshreport.Server) string {
	if server.Version == "" {
		return server.Program + " (version not known)"
	}
	return server.Program + " (OpenSSH " + server.Version + ")"
}

// drawAuthorizedKeys shows the keys that can log in to an SSH server: the
// poor ones by user, the rest only counted.
func drawAuthorizedKeys(d subject.Drawing, report *hostreport.Report, server opensshreport.Server, v *judgement.Report) {
	a := server.AuthorizedKeys
	if a == nil || (a.Keys == 0 && a.NotRead == 0 && a.Command == "") {
		return
	}
	title := "Keys that can log in (authorized keys)"
	refusedBy := server.LoginKeysRefusedBy()
	if refusedBy != "" {
		title = "Authorized keys, not accepted"
	}
	d.Subheading(partTitle(report, server, title))
	if refusedBy != "" {
		d.NoteAt(4, "The server does not let anybody log in with a key, because of "+refusedBy+". These keys would work again if that were changed.")
	}
	d.Line(4, wording.Count(a.Keys, "key")+" for "+wording.Count(a.Users, "user")+". Files: "+a.Files+".")
	// What the tables below leave out, said before them.
	notes := []string{"Quantum-vulnerable keys are counted by kind, not listed by user, as that would list nearly every key. Only keys the policy rejects for another reason are listed by user"}
	if a.NotRead > 0 {
		notes = append(notes, "the key files of "+wording.Count(a.NotRead, "user")+" could not be read (run as root)")
	}
	if a.Command != "" {
		notes = append(notes, "more keys come from AuthorizedKeysCommand ("+a.Command+"), which is not run, so they are not known")
	}
	d.NoteAt(4, strings.Join(notes, "; ")+".")
	if len(a.Kinds) > 0 {
		d.NamedTable(4, []string{"KEY", "KEYS", "USERS", d.VerdictColumn()}, authorizedKindRows(d, server, v))
	}
	if poor := a.PoorKeys(v); len(poor) > 0 {
		rows := [][]string{}
		for _, k := range poor {
			lines := []string{}
			for _, n := range k.Lines {
				lines = append(lines, fmt.Sprint(n))
			}
			judged := v.Of(opensshreport.PartPoorAuthorized, k.Key)
			rows = append(rows, []string{k.User, fmt.Sprintf("%d × %s", len(k.Lines), k.Key),
				k.File + " (line " + strings.Join(lines, ", ") + ")", d.ExtraReasonsCell(judged)})
		}
		d.Label(4, "Keys the policy rejects for another reason, by user:")
		d.NamedTable(6, []string{"USER", "POOR KEYS", "WHERE", d.VerdictColumn()}, rows)
	}
	if len(a.Authorities) > 0 {
		rows := [][]string{}
		for _, k := range a.Authorities {
			judged := v.Of(opensshreport.PartAuthorizedAuthority, k.Key)
			verdict := d.RootVerdict(judged)
			if leavesOut(server.SignatureSettings, authorityList, server.Version, k.Algorithm, k.Curve) {
				verdict = addToVerdict(verdict, notAccepted(authorityList))
			}
			rows = append(rows, []string{k.User, k.Key, fmt.Sprintf("%s (line %d)", k.File, k.Line), verdict})
		}
		d.Label(4, "Certificate authorities trusted for logging in (cert-authority lines):")
		d.NamedTable(6, []string{"USER", "AUTHORITY KEY", "WHERE", d.VerdictColumn()}, rows)
	}
}

// authorizedKindRows are the rows of the table of authorized keys by kind:
// how many keys of the kind, for how many users, and the policy's verdict. A
// result saved before every key was recorded by user has no count of users,
// which is then left empty.
func authorizedKindRows(d subject.Drawing, server opensshreport.Server, v *judgement.Report) [][]string {
	a := server.AuthorizedKeys
	users := usersByKind(a)
	rows := [][]string{}
	for _, kind := range a.Kinds {
		count := ""
		if a.UserKeys != nil {
			count = strconv.Itoa(users[kind.Key])
		}
		verdict := d.VerdictCell(v.Of(opensshreport.PartAuthorizedKind, kind.Key))
		switch {
		case leavesOut(server.SignatureSettings, pubkeyList, server.Version, kind.Algorithm, kind.Curve):
			verdict = addToVerdict(verdict, notAccepted(pubkeyList))
		case tooShort(server.SignatureSettings, kind.Algorithm, int(kind.Bits), false):
			verdict = addToVerdict(verdict, tooShortReason("not accepted"))
		}
		rows = append(rows, []string{kind.Key, strconv.Itoa(kind.Count), count, verdict})
	}
	return rows
}

// usersByKind counts the users that have a key of each kind.
func usersByKind(a *opensshreport.AuthorizedKeys) map[string]int {
	seen := map[[2]string]bool{}
	count := map[string]int{}
	for _, k := range a.UserKeys {
		if !seen[[2]string{k.Key, k.User}] {
			seen[[2]string{k.Key, k.User}] = true
			count[k.Key]++
		}
	}
	return count
}

// AddToCBOM adds, for each server, a protocol component pointing at the
// algorithms its own sshd_config allows and the host keys it holds, with
// what can log in as properties. (Names that come from the crypto policy
// are added with the policy.)
func (Server) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, server := range report.SSHServers {
		assets := []subject.Asset{}
		for _, kex := range server.KeyExchange {
			assets = append(assets, subject.Algorithm{Name: kex.Name, Role: subject.KeyExchange, Primitives: kex.Primitives})
		}
		for _, key := range server.HostKeyAlgorithms {
			assets = append(assets, subject.Algorithm{Name: key.Name, Role: subject.Signature, Primitives: key.Primitives})
		}
		assets = append(assets, signatureAssets(server.SignatureSettings)...)
		assets = append(assets, symmetricAssets(server.Ciphers, server.MACs)...)
		for _, key := range server.HostKeys {
			if key.Type == "" {
				continue
			}
			// Named as every other key's algorithm is, so that it is the same
			// component.
			assets = append(assets, subject.Algorithm{Name: certinfo.KeyAlgorithmName(key.Kind, int(key.Bits), key.Curve), Role: subject.Signature, Primitives: key.Algorithm.Primitives})
		}
		assets = append(assets, authorityAssets(server.UserCAKeys)...)
		for _, cert := range server.HostCertificates {
			if cert.Note != "" {
				continue
			}
			assets = append(assets,
				subject.Algorithm{Name: certinfo.KeyAlgorithmName(cert.KeyKind, int(cert.Bits), cert.Curve), Role: subject.Signature, Primitives: cert.Key.Primitives},
				subject.Algorithm{Name: certinfo.KeyAlgorithmName(cert.AuthorityKind, int(cert.AuthorityBits), cert.AuthorityCurve), Role: subject.Signature,
					Primitives: cert.Authority.Primitives})
		}
		if len(assets) == 0 {
			continue
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:  "protocol:sshd:" + server.Path,
			Name: "SSH server (" + server.Path + ")",
			Kind: "ssh", Version: "2.0",
			Properties: append([]subject.Property{{Name: "clavesight:source", Value: strings.Join(server.Files, ", ")}},
				authorizedKeyProperties(server.AuthorizedKeys, report.Verdicts)...),
			Assets: assets,
		})
	}
}

// authorityAssets are the certificate authority keys a server or client
// trusts, as signature algorithm components.
func authorityAssets(keys []opensshreport.AuthorityKey) []subject.Asset {
	assets := []subject.Asset{}
	for _, key := range keys {
		if key.Note != "" {
			continue
		}
		assets = append(assets, subject.Algorithm{Name: certinfo.KeyAlgorithmName(key.Kind, int(key.Bits), key.Curve),
			Role: subject.Signature, Primitives: key.Algorithm.Primitives})
	}
	return assets
}

// authorizedKeyProperties says what can log in to an SSH server, as the
// report does: the keys counted by kind (clavesight:ssh-authorized-keys),
// and only the poor ones by user (clavesight:ssh-poor-authorized-keys) and
// the certificate authorities (clavesight:ssh-authorized-authority).
func authorizedKeyProperties(a *opensshreport.AuthorizedKeys, verdicts *judgement.Report) []subject.Property {
	if a == nil || (a.Keys == 0 && a.NotRead == 0) {
		return nil
	}
	counts := []string{}
	for _, kind := range a.Kinds {
		counts = append(counts, fmt.Sprintf("%d %s", kind.Count, kind.Key))
	}
	summary := wording.Count(a.Keys, "key") + " for " + wording.Count(a.Users, "user")
	if len(counts) > 0 {
		summary += ": " + strings.Join(counts, ", ")
	}
	if a.NotRead > 0 {
		summary += "; the files of " + wording.Count(a.NotRead, "user") + " not read"
	}
	properties := []subject.Property{{Name: "clavesight:ssh-authorized-keys", Value: summary}}
	for _, k := range a.PoorKeys(verdicts) {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-poor-authorized-keys",
			Value: fmt.Sprintf("%s: %d %s in %s", k.User, len(k.Lines), k.Key, k.File)})
	}
	for _, k := range a.Authorities {
		properties = append(properties, subject.Property{Name: "clavesight:ssh-authorized-authority",
			Value: fmt.Sprintf("%s: %s in %s line %d", k.User, k.Key, k.File, k.Line)})
	}
	return properties
}

// Rows is what the SSH servers add to the software tables.
func (s Server) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance: s.compliance(report, v, d),
		Findings:   s.findingsShown(report),
	}
}

// compliance gives the COMPLIANCE cell of each server in the TLS AND SSH SOFTWARE
// table (subject.Tabled).
func (Server) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, server := range report.SSHServers {
		if cell := d.PolicyColumn(v.Of(opensshreport.PartOpenSSHServer, server.Path), nil); cell != "" {
			cells[server.Path] = cell
		}
	}
	return cells
}

// findingsShown are the servers that are rows of the table.
func (Server) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	for _, server := range report.SSHServers {
		items = append(items, opensshreport.ServerItem(server))
	}
	return items
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Server) Section() subject.Section { return subject.SectionSSH }
