package output

// This file writes the text form of a host report: a scan of the machine
// clavesight ran on ("clavesight host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// WriteHostText writes one host report as plain text.
func WriteHostText(w io.Writer, report *hostreport.Report) error {
	return writeHost(w, report, &document{})
}

// WriteHostMarkdown writes one host report as Markdown.
func WriteHostMarkdown(w io.Writer, report *hostreport.Report) error {
	// The host report is long, so it starts with a table of contents.
	return writeHost(w, report, &document{markdown: true, contents: true, contentsAt: -1})
}

// WriteHostHTML writes one host report as a web page.
func WriteHostHTML(w io.Writer, report *hostreport.Report) error {
	// The host report is long, so its page starts with a table of
	// contents.
	return writeHost(w, report, &document{html: true, contents: true, contentsAt: -1})
}

// writeHost writes one host report into text, which says whether it is to
// be plain text, Markdown or a web page.
func writeHost(w io.Writer, report *hostreport.Report, doc *document) error {
	text := *doc
	m := report.Machine

	title(&text, "CLAVESIGHT HOST REPORT")
	operatingSystem := m.OSName
	if m.OSID != "" {
		operatingSystem += " (" + m.OSID + ")"
	}
	machineID := m.MachineID
	if machineID != "" && m.MachineIDSource != "" {
		machineID += " (from " + m.MachineIDSource + ")"
	}
	packageManager := report.PackageManager
	if packageManager == "" {
		packageManager = "(none)"
	}
	rows := [][]string{{"Machine:", m.HostName}}
	if machineID != "" {
		rows = append(rows, []string{"Machine ID:", machineID})
	}
	rows = append(rows,
		[]string{"System:", operatingSystem},
		[]string{"Architecture:", m.Architecture},
		[]string{"Addresses:", noneIfEmpty(addressText(m))},
		[]string{"Administrator:", m.Administrator},
		[]string{"FIPS mode:", report.FIPSMode},
		[]string{"Packages from:", packageManager},
	)
	if chip := report.TPM; chip != nil {
		value := strings.TrimPrefix(chip.String(), "TPM ")
		if chip.Note != "" {
			value += " (" + chip.Note + ")"
		}
		rows = append(rows, []string{"TPM:", value})
	}
	// Scanned and Policy end the details table, as in every report.
	rows = append(rows,
		[]string{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.UTC().Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		[]string{"Policy:", policyText(orNotJudged(report.Verdicts).Policy)},
	)
	table(&text, 0, rows)

	// The two summary lines, as in every report; the TLS and SSH readiness
	// answers are in the brackets of the first.
	summaryLines(&text, summariseHost(report.PQReadiness))
	// For a machine only: what the disk search covered, so the reader knows
	// what the rest of the report covers before reading it.
	writeDiskSearch(&text, report.DiskSearch)

	others := writeCryptographyFound(&text, report)
	writeDiskEncryption(&text, report.DiskEncryption, report.PQReadiness, report.Verdicts)
	writeHostPackages(&text, report.PackageManager, report.Packages)
	if report.CryptoPolicy != nil {
		writeCryptoPolicy(&text, report.CryptoPolicy, report.Verdicts)
	}
	writeSSHServers(&text, report.SSHServers, report.Verdicts)
	writeSSHClients(&text, report.SSHClients, report.Verdicts)
	writeVPN(&text, report.VPN, report.PQReadiness, report.Verdicts)
	if report.SChannel != nil {
		writeSChannel(&text, report.SChannel, report.Verdicts)
	}
	if report.DotNet != nil {
		writeDotNet(&text, report.DotNet)
	}
	if report.WindowsCrypto != nil {
		writeWindowsCrypto(&text, report.WindowsCrypto)
	}
	writeOpenSSLConfigs(&text, report.OpenSSLConfigs)
	writeTrustStores(&text, report.TrustStores, report.RefusedCAs, report.Machine.OS == "windows", report.Verdicts)
	writeCertificates(&text, report.Certificates, report.Verdicts)
	writeCertificateFiles(&text, report)
	writeStoreCertificates(&text, report)
	writeKeyFiles(&text, report.KeyFiles, report.Verdicts)
	writeSigningKeys(&text, report)
	writeSecureBoot(&text, report.SecureBoot, report.Verdicts)
	writeKernelKeys(&text, report.KernelKeys, report.Verdicts)
	writeJava(&text, report.Java, report.PQReadiness, report.Verdicts)
	writeOtherFindings(&text, report)
	writeOtherLibraries(&text, others)
	writeList(&text, "NOTES", "", readableNotes(notesWith(report.Notes, report.Verdicts)))
	writeList(&text, "PROBLEMS", "What the scan could not do, so the report may be incomplete there.", report.Problems)

	return writeOut(w, &text)
}

// writeOtherFindings lists the non-compliant findings that no other
// section shows with its verdict. Almost every finding is beside what it
// judges (a row's COMPLIANCE column, a host key, a root, a certificate), and
// listing them again here only repeated them (the user's choice,
// 2026-12-11), so the section is written only when something is left: a
// kind of finding added later, until its section shows it. The full list
// is in the JSON report and the readiness report made with -from.
// NOT COVERED BY POLICY follows in the same way.
func writeOtherFindings(text *document, report *hostreport.Report) {
	other := func(lines []string) []string {
		kept := []string{}
		for _, line := range tableFindings(report, lines) {
			if !shownInItsSection(line) {
				kept = append(kept, line)
			}
		}
		return kept
	}
	verdicts := orNotJudged(report.Verdicts)
	writeList(text, "OTHER NON-COMPLIANT FINDINGS", "Non-compliant items not shown in the sections above.", other(verdicts.NonCompliant))
	writeList(text, "NOT COVERED BY POLICY", "Items the policy has no rule for, so they are neither compliant nor non-compliant.", other(verdicts.NotCovered))
}

// shownInItsSection says whether a finding is shown, with its verdict, in
// the section about it: the SSH settings, host keys and certificate
// authority keys, the trust stores' roots, the machine's certificates, the
// certificate and key files, the software-signing keys, the disks, the crypto policy and SChannel. The beginnings are those the
// policy step writes (policy/host.go).
func shownInItsSection(finding string) bool {
	for _, start := range []string{"SSH server host key ", "SSH host certificate ", "SSH user certificate authority key in ",
		"SSH host certificate authority key in ", "SSH authorized keys of ", "Trusted root CA ", "Machine certificate ", "Certificate file ", "Certificate in Windows store ", "Private key file ", "Package signing key (", "Secure Boot ", "Kernel key in ", "Kernel module signatures", "Disk encryption: ", "Disk unlock: ",
		"Crypto policy ", "SChannel"} {
		if strings.HasPrefix(finding, start) {
			return true
		}
	}
	for _, part := range []string{" allows SSH server key exchange: ", " allows SSH server host key algorithm: ", " allows SSH client key exchange: "} {
		if strings.Contains(finding, part) {
			return true
		}
	}
	return false
}

// writeHostPackages lists, on Windows, the installed programs that bring
// cryptography of their own (OpenSSL, Java, Python, a browser and so on),
// which can carry their own copies of libraries.
//
// Elsewhere the list is the cryptography packages that own no library in
// TLS AND SSH SOFTWARE: command-line tools (openssl, gnutls-bin), parts of
// libraries already listed (Nettle's libhogweed), the crypto policy's
// package. It is in the JSON report and the CBOM for a complete
// inventory, but not here: nothing in it is judged or needs action on its
// own, and an "openssl" package listed without a word made readers worry
// (the user's choice, 2026-12-11).
func writeHostPackages(text *document, manager string, packages []hostreport.Package) {
	if len(packages) == 0 || manager != "Windows installed programs" {
		return
	}
	heading(text, "INSTALLED PROGRAMS WITH THEIR OWN CRYPTOGRAPHY")
	explain(text, "Installed programs that bring cryptography of their own, and so can carry their own copies of libraries.")
	rows := [][]string{}
	for _, p := range packages {
		rows = append(rows, []string{p.Name, noneIfEmpty(p.Version), p.Publisher})
	}
	namedTable(text, 2, []string{"NAME", "VERSION", "PUBLISHER"}, rows)
}

// writeDotNet shows the .NET Framework's TLS settings.
func writeDotNet(text *document, d *hostreport.DotNetFramework) {
	heading(text, ".NET FRAMEWORK")
	explain(text, "The settings that decide which TLS versions .NET Framework programs use.")
	versions := []string{}
	if d.Version != "" {
		versions = append(versions, d.Version)
	}
	if d.Version35 {
		versions = append(versions, "3.5")
	}
	table(text, 2, [][]string{{"Installed:", strings.Join(versions, ", ")}})
	shown := func(value string) string {
		if value == "" {
			return "not set"
		}
		return value
	}
	rows := [][]string{{"RUNTIME", "PROGRAMS", "SYSTEMDEFAULTTLSVERSIONS", "SCHUSESTRONGCRYPTO"}}
	for _, s := range d.Settings {
		rows = append(rows, []string{s.Runtime, s.Programs, shown(s.SystemDefaultTLSVersions), shown(s.SchUseStrongCrypto)})
	}
	headedTable(text, 2, rows)
}

// writeSChannel shows what Windows' own TLS allows, classified.
func writeSChannel(text *document, s *hostreport.SChannel, v *judgement.Report) {
	heading(text, "SCHANNEL")
	explain(text, "Windows' own TLS, used by Windows itself and by most Windows programs: what its settings allow.")
	table(text, 2, [][]string{
		{"Defaults for:", fmt.Sprintf("Windows build %d", s.WindowsBuild)},
		{"Read from:", strings.Join(s.RegistryKeys, ", ")},
	})

	subheading(text, "Protocol versions (server / client)")
	// One row per version: both sides side by side.
	rows := [][]string{}
	for i := 0; i+1 < len(s.Protocols); i += 2 {
		server, client := s.Protocols[i], s.Protocols[i+1]
		verdict := v.Of(hostreport.PartSChannelProtocol, hostreport.ProtocolSideItem(server.Name, server.Side))
		if verdict.Classification == "" {
			verdict = v.Of(hostreport.PartSChannelProtocol, hostreport.ProtocolSideItem(client.Name, client.Side))
		}
		rows = append(rows, []string{server.Name, server.Status, client.Status, verdictText(verdict)})
	}
	namedTable(text, 4, []string{"VERSION", "SERVER", "CLIENT", verdictColumn}, rows)
	for _, p := range s.Protocols {
		if !strings.HasPrefix(p.Setting, "Windows default") {
			line(text, 4, fmt.Sprintf("%s (%s): %s", p.Name, p.Side, p.Setting))
		}
	}

	sections := []struct {
		title   string
		from    string
		part    string
		entries []hostreport.SChannelEntry
	}{
		{"Cipher suites, in order", s.CipherSuitesFrom, hostreport.PartSChannelSuite, s.CipherSuites},
		{"Groups (key exchange), in order", s.GroupsFrom, hostreport.PartSChannelGroup, s.Groups},
		{"Signature schemes", s.SignatureSchemesFrom, hostreport.PartSChannelScheme, s.SignatureSchemes},
	}
	for _, section := range sections {
		subheading(text, section.title+" (from "+section.from+")")
		rows := [][]string{}
		for _, e := range section.entries {
			name := e.Name
			if e.WindowsName != "" {
				name += " [" + e.WindowsName + "]"
			}
			status := ""
			if e.Status != "enabled" {
				status = e.Status
				if strings.HasPrefix(e.Setting, "Enabled=0") {
					status += ": " + e.Setting
				}
			}
			verdict := v.Of(section.part, e.Name)
			classification := verdictText(verdict)
			if verdict.Classification == "" {
				classification = notAssessed("")
			}
			rows = append(rows, []string{name, classification, status})
		}
		namedTable(text, 4, []string{"NAME", verdictColumn, "STATUS"}, rows)
	}

	subheading(text, "Smallest keys accepted")
	rows = [][]string{}
	for _, k := range s.KeySizes {
		verdict := v.Of(hostreport.PartSChannelKeySize, hostreport.KeySizeItem(k.Name, k.Bits))
		classification := verdictText(verdict)
		if verdict.Classification == "" {
			classification = notAssessed("no suites using it are on")
		}
		rows = append(rows, []string{k.Name, fmt.Sprintf("%d bits", k.Bits), k.Setting, classification})
	}
	namedTable(text, 4, []string{"ALGORITHM", "SMALLEST", "SETTING", verdictColumn}, rows)
	if len(s.OtherSettings) > 0 {
		subheading(text, "Other SChannel settings (shown, not applied above)")
		for _, setting := range s.OtherSettings {
			line(text, 4, setting)
		}
	}
}

// writeWindowsCrypto lists Windows' cryptography files and the
// public-key algorithms CNG offers.
func writeWindowsCrypto(text *document, w *hostreport.WindowsCrypto) {
	heading(text, "WINDOWS CRYPTOGRAPHY")
	explain(text, "Windows' own cryptography (CNG), which SChannel and many programs use.")
	subheading(text, "System files")
	rows := [][]string{}
	for _, f := range w.SystemFiles {
		rows = append(rows, []string{f.Name, noneIfEmpty(f.Version), f.Role})
	}
	namedTable(text, 4, []string{"FILE", "VERSION", "ROLE"}, rows)
	subheading(text, "Public-key algorithms CNG offers")
	byKind := map[string][]string{}
	kinds := []string{}
	for _, a := range w.CNGAlgorithms {
		if byKind[a.Kind] == nil {
			kinds = append(kinds, a.Kind)
		}
		byKind[a.Kind] = append(byKind[a.Kind], a.Name)
	}
	rows = [][]string{}
	for _, kind := range kinds {
		rows = append(rows, []string{kind + ":", strings.Join(byKind[kind], ", ")})
	}
	table(text, 4, rows)
	if len(w.Capabilities) > 0 {
		line(text, 4, fmt.Sprintf("Post-quantum: %s (in CNG; SChannel uses them only if its groups list names them)", strings.Join(w.Capabilities, ", ")))
	}
}

// writeCryptoPolicy shows the system-wide crypto policy and every
// algorithm it allows, classified.
func writeCryptoPolicy(text *document, policy *hostreport.CryptoPolicy, v *judgement.Report) {
	heading(text, "CRYPTO POLICY")
	explain(text, "The system-wide setting that decides which algorithms most of the system's libraries and programs allow.")
	table(text, 2, [][]string{
		{"Policy:", policy.Name + " (set with update-crypto-policies)"},
		{"Read from:", noneIfEmpty(strings.Join(policy.Files, ", "))},
	})

	sections := []struct {
		title      string
		part       string
		algorithms []hostreport.Algorithm
		note       string
		optional   bool
	}{
		{"TLS versions (OpenSSL)", hostreport.PartPolicyTLSVersion, policy.TLSVersions, "", false},
		{"TLS groups (OpenSSL)", hostreport.PartPolicyTLSGroup, policy.TLSGroups, policy.TLSGroupsNote, false},
		{"TLS signature schemes (OpenSSL)", hostreport.PartPolicyTLSScheme, policy.TLSSignatureSchemes, "", false},
		{"TLS groups (GnuTLS)", hostreport.PartPolicyGnuTLSGroup, policy.GnuTLSGroups, "", true},
		{"TLS groups (NSS)", hostreport.PartPolicyNSSGroup, policy.NSSGroups, "", true},
		{"SSH server key exchange (OpenSSH)", hostreport.PartPolicySSHKex, policy.SSHServerKeyExchange, "", false},
		{"SSH client key exchange (OpenSSH)", hostreport.PartPolicySSHClientKex, policy.SSHClientKeyExchange, "", true},
		{"SSH key exchange (libssh)", hostreport.PartPolicyLibsshKex, policy.LibsshKeyExchange, "", true},
		{"SSH server host key algorithms (OpenSSH)", hostreport.PartPolicySSHHostKey, policy.SSHServerHostKeys, "", false},
	}
	for _, section := range sections {
		// The lists for the other libraries appear only where the policy
		// has a file for them (older releases have none).
		if section.optional && len(section.algorithms) == 0 {
			continue
		}
		subheading(text, section.title)
		if section.note != "" {
			noteAt(text, 4, sentence(section.note))
			continue
		}
		rows := [][]string{}
		for _, a := range section.algorithms {
			rows = append(rows, []string{a.Name, verdictText(v.Of(section.part, a.Name))})
		}
		namedTable(text, 4, algorithmColumns, rows)
	}
}

// writeSSHServers shows each OpenSSH server's key exchange setting.
func writeSSHServers(text *document, servers []hostreport.SSHServer, v *judgement.Report) {
	if len(servers) == 0 {
		return
	}
	heading(text, "SSH SERVER SETTINGS")
	explain(text, "How this machine's SSH server is set up: the key exchanges it offers, and the host keys that prove its identity.")
	for _, server := range servers {
		subheading(text, server.Path)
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
		rows = append(rows, symmetricSettingRows(server.CiphersSetting, server.CiphersSetIn, server.MACsSetting, server.MACsSetIn, "sshd")...)
		table(text, 4, rows)
		rows = [][]string{}
		for _, a := range server.KeyExchange {
			rows = append(rows, []string{a.Name, verdictText(v.Of(hostreport.PartSSHDKex, a.Name))})
		}
		for _, a := range server.HostKeyAlgorithms {
			rows = append(rows, []string{a.Name + " (host key algorithm)", verdictText(v.Of(hostreport.PartSSHDHostAlgo, a.Name))})
		}
		rows = append(rows, symmetricRows(v, hostreport.PartSSHDCipher, server.Ciphers, hostreport.PartSSHDMAC, server.MACs)...)
		if len(rows) > 0 {
			namedTable(text, 6, algorithmColumns, rows)
		}

		// The host keys themselves.
		rows = [][]string{}
		for _, key := range server.HostKeys {
			if key.Note != "" {
				rows = append(rows, []string{key.Path, key.Note})
				continue
			}
			description := keyText(key.Kind, key.Bits, "")
			verdict := verdictText(v.Of(hostreport.PartSSHDHostKey, key.Path))
			if key.NotOffered {
				verdict += " (not offered: HostKeyAlgorithms leaves it out)"
			}
			rows = append(rows, []string{key.Path, description + " " + key.SHA256Fingerprint, verdict})
		}
		if len(rows) > 0 {
			label(text, 4, "Host keys:")
			namedTable(text, 6, []string{"FILE", "KEY", verdictColumn}, rows)
		}
		if server.HostKeysUnreadable != "" {
			noteAt(text, 4, "Host keys may be incomplete: could not read "+server.HostKeysUnreadable+".")
		}

		writeAuthorityKeys(text, "Trusted user certificate authorities (TrustedUserCAKeys):", server.UserCAKeys, v, hostreport.PartUserCA)
		writeAuthorizedKeys(text, server.AuthorizedKeys, v)

		// The host certificates (HostCertificate lines).
		for _, cert := range server.HostCertificates {
			if cert.Note != "" {
				line(text, 4, fmt.Sprintf("Host certificate %s: %s", cert.Path, cert.Note))
				continue
			}
			valid := cert.ValidAfter + " to " + cert.ValidBefore
			if cert.Expired {
				valid += " (expired)"
			}
			label(text, 4, "Host certificate: "+cert.Path)
			table(text, 6, [][]string{
				{"Key:", keyText(cert.KeyKind, cert.Bits, "") + withVerdict(v.Of(hostreport.PartHostCertKey, cert.Path))},
				{"Certificate ID:", cert.KeyID},
				{"Valid for names:", noneIfEmpty(strings.Join(cert.Principals, ", "))},
				{"Valid:", valid},
				{"Signed by key:", keyText(cert.AuthorityKind, cert.AuthorityBits, "") + ", " + cert.AuthoritySHA256 +
					withVerdict(v.Of(hostreport.PartHostCertAuthority, cert.Path))},
			})
		}
	}
}

// writeSSHClients shows each OpenSSH client's key exchange setting, and the
// settings that apply only to some hosts.
func writeSSHClients(text *document, clients []hostreport.SSHClient, v *judgement.Report) {
	if len(clients) == 0 {
		return
	}
	heading(text, "SSH CLIENT SETTINGS")
	explain(text, "How this machine's SSH client is set up: the key exchanges it offers when it connects to a server.")
	for _, client := range clients {
		subheading(text, client.Path)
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
		rows = append(rows, symmetricSettingRows(client.CiphersSetting, client.CiphersSetIn, client.MACsSetting, client.MACsSetIn, "ssh")...)
		table(text, 4, rows)
		rows = [][]string{}
		for _, a := range client.KeyExchange {
			rows = append(rows, []string{a.Name, verdictText(v.Of(hostreport.PartSSHClientKex, a.Name))})
		}
		rows = append(rows, symmetricRows(v, hostreport.PartSSHCipher, client.Ciphers, hostreport.PartSSHMAC, client.MACs)...)
		if len(rows) > 0 {
			namedTable(text, 6, algorithmColumns, rows)
		}
		writeAuthorityKeys(text, "Trusted host certificate authorities (@cert-authority):", client.HostAuthorities, v, hostreport.PartHostCA)
		if len(client.UserIncludes) > 0 {
			line(text, 4, "Not read (a user's own files): "+strings.Join(client.UserIncludes, ", "))
		}
		if len(client.Overrides) > 0 {
			label(text, 4, "Only for some hosts:")
			rows = [][]string{}
			for _, o := range client.Overrides {
				ready := "no post-quantum key exchange named"
				if o.PostQuantum {
					ready = "names a post-quantum key exchange"
				}
				rows = append(rows, []string{o.File, o.Condition, o.Value, ready})
			}
			namedTable(text, 6, []string{"FILE", "CONDITION", "SETTING", "POST-QUANTUM"}, rows)
		}
	}
}

// writeVPN lists the IPsec connections and WireGuard tunnels found in the
// machine's VPN settings, and whether each protects recorded traffic.
func writeVPN(text *document, vpn *hostreport.VPNSettings, r *hostreport.PQReadiness, v *judgement.Report) {
	if vpn == nil {
		return
	}
	heading(text, "VPN SETTINGS")
	explain(text, "The VPN connections set up on this machine (strongSwan, Libreswan, WireGuard), and whether each would keep recorded traffic secret from a quantum computer.")
	if r != nil && r.VPN != "" {
		table(text, 2, [][]string{{"Post-quantum (VPN):", answerText(r.VPN)}})
	}
	for _, c := range vpn.IPsec {
		subheading(text, c.Software+" connection "+c.Name)
		proposals := c.Proposals
		if proposals == "" {
			proposals = "not set: " + c.Software + "'s default proposals apply"
		}
		rows := [][]string{{"File:", c.File}, {"IKE version:", c.IKEVersion}, {"IKE proposals:", proposals}}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			rows = append(rows, []string{"Set in:", c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			rows = append(rows, []string{"ESP proposals:", esp})
		}
		rows = append(rows, []string{"Post-quantum:", answerText(c.PostQuantum) + " (" + c.Why + ")"})
		table(text, 4, rows)
		rows = [][]string{}
		for _, a := range c.KeyExchange {
			rows = append(rows, []string{a.Name + " (key exchange)", verdictText(v.Of(hostreport.PartVPNKex, a.Name))})
		}
		if len(rows) > 0 {
			namedTable(text, 6, algorithmColumns, rows)
		}
	}
	for _, t := range vpn.WireGuard {
		subheading(text, "WireGuard tunnel "+t.Name)
		peers := wording.Count(t.Peers, "peer") + ", " + strconv.Itoa(t.PeersWithPresharedKey) + " with a pre-shared key"
		if t.PeersKeyElsewhere > 0 {
			peers += ", " + strconv.Itoa(t.PeersKeyElsewhere) + " with one kept outside the file"
		}
		rows := [][]string{{"File:", t.File + " (" + t.Source + ")"}, {"Peers:", peers}}
		if t.PostQuantum != "" {
			rows = append(rows, []string{"Post-quantum:", answerText(t.PostQuantum) + " (" + t.Why + ")"})
		}
		table(text, 4, rows)
		rows = [][]string{}
		for _, a := range t.KeyExchange {
			rows = append(rows, []string{a.Name + " (key exchange)", verdictText(v.Of(hostreport.PartWireGuardKex, a.Name))})
		}
		namedTable(text, 6, algorithmColumns, rows)
	}
	if len(vpn.NotRead) > 0 {
		line(text, 2, "Not readable (run as root to read them): "+strings.Join(vpn.NotRead, ", "))
	}
}

// symmetricSettingRows are the Ciphers and MACs lines of an SSH server's or
// client's settings table. program is "sshd" or "ssh", for "not set".
func symmetricSettingRows(ciphers, ciphersSetIn, macs, macsSetIn, program string) [][]string {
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

// symmetricRows are the algorithm table's rows for the ciphers and MACs a
// setting allows.
func symmetricRows(v *judgement.Report, cipherPart string, ciphers []hostreport.Algorithm, macPart string, macs []hostreport.Algorithm) [][]string {
	rows := [][]string{}
	for _, a := range ciphers {
		rows = append(rows, []string{a.Name + " (cipher)", verdictText(v.Of(cipherPart, a.Name))})
	}
	for _, a := range macs {
		rows = append(rows, []string{a.Name + " (MAC)", verdictText(v.Of(macPart, a.Name))})
	}
	return rows
}

// versionedProgram is the sshd program with its version, if known.
func versionedProgram(server hostreport.SSHServer) string {
	if server.Version == "" {
		return server.Program + " (version not known)"
	}
	return server.Program + " (OpenSSH " + server.Version + ")"
}

// writeOpenSSLConfigs describes each openssl.cnf.
func writeOpenSSLConfigs(text *document, configs []hostreport.OpenSSLConfig) {
	if len(configs) == 0 {
		return
	}
	heading(text, "OPENSSL CONFIGURATION")
	explain(text, "The settings file OpenSSL reads, which can change what the programs using OpenSSL offer.")
	for _, config := range configs {
		subheading(text, config.Path)
		usesPolicy := "no"
		if config.UsesCryptoPolicy {
			usesPolicy = "yes"
		}
		rows := [][]string{
			{"Used by:", strings.Join(config.Libraries, ", ")},
			{"Uses the crypto policy:", usesPolicy},
			{"Providers switched on:", noneIfEmpty(strings.Join(config.Providers, ", "))},
		}
		if len(config.AutomaticProviders) > 0 {
			rows = append(rows, []string{"Loaded automatically:", strings.Join(config.AutomaticProviders, ", ") +
				" (the system is in FIPS mode, and this OpenSSL then loads them itself and uses only the fips provider's algorithms)"})
		}
		rows = append(rows,
			[]string{"Includes:", noneIfEmpty(strings.Join(config.Includes, ", "))},
			[]string{"Own TLS settings:", noneIfEmpty(strings.Join(config.Settings, "; "))})
		table(text, 4, rows)
	}
}

// writeTrustStores shows the trust stores in three tables rather than a
// block per store, so it is easy to see where one store ends: the stores
// themselves, the roots that need attention (non-compliant, not covered by
// the policy, or not CA certificates), and the roots added locally. A root
// found in several stores is one row naming them all. The full lists of
// roots, in the JSON, are long and mostly the same on every machine.
func writeTrustStores(text *document, stores []hostreport.TrustStore, refused []hostreport.RefusedCAs, windows bool, v *judgement.Report) {
	if len(stores) == 0 && len(refused) == 0 {
		return
	}
	heading(text, "TRUST STORES")
	explain(text, "Trusted root certificate authorities.")
	if len(stores) == 0 {
		note(text, "(none found)")
	}

	// One row per store.
	if len(stores) > 0 {
		// The long columns last, so the short ones stay together. Each
		// different note gets a number, given in the KIND column and
		// explained under the table.
		rows := [][]string{{"STORE", "KIND", "ROOTS", "NOT IN SYSTEM STORE", "IGNORED", "DEFAULT FOR", "LINKED FROM", "IDENTICAL COPIES"}}
		notes := []string{}
		extra := false // some store trusts roots the system store does not
		for _, store := range stores {
			kind := store.Kind
			if store.Note != "" {
				number := slices.Index(notes, store.Note) + 1
				if number == 0 {
					notes = append(notes, store.Note)
					number = len(notes)
				}
				kind += fmt.Sprintf(" (note %d)", number)
			}
			copies := []string{}
			for _, name := range store.AlsoAt {
				if !slices.Contains(store.Links, name) {
					copies = append(copies, name)
				}
			}
			roots := fmt.Sprintf("%d", len(store.Roots))
			if store.AddedLocally > 0 {
				roots += fmt.Sprintf(" (%d added locally)", store.AddedLocally)
			}
			leftOut := []string{}
			if store.ExpiredLeftOut > 0 {
				leftOut = append(leftOut, fmt.Sprintf("%d expired", store.ExpiredLeftOut))
			}
			if store.NotSelfSignedLeftOut > 0 {
				leftOut = append(leftOut, fmt.Sprintf("%d not roots", store.NotSelfSignedLeftOut))
			}
			notInSystem := ""
			if store.NotInSystemStore > 0 {
				notInSystem = fmt.Sprintf("%d", store.NotInSystemStore)
				extra = true
			}
			rows = append(rows, []string{store.Path, kind, roots, notInSystem, strings.Join(leftOut, ", "), strings.Join(store.UsedBy, ", "),
				strings.Join(store.Links, ", "), strings.Join(copies, ", ")})
		}
		headedTable(text, 2, rows)
		// The column's explanation straight after the table, before the
		// numbered notes, so it is read with the table.
		if extra {
			note(text, "The NOT IN SYSTEM STORE column is a count of the particular store's roots which "+systemStoreName(stores)+" does not trust. "+
				"A program using this store trusts them anyway; often it is an old copy that still holds roots the system has since removed, "+
				"and it will not receive post-quantum roots when the system does. The JSON report names them.")
		}
		for i, noteText := range notes {
			note(text, fmt.Sprintf("Note %d: %s.", i+1, upperFirst(noteText)))
		}
	}

	// The roots needing attention and those added locally, each root once
	// with every store it is in (matched by fingerprint).
	type rootRow struct {
		cells       []string
		stores      []string
		fingerprint string
	}
	collect := func(wanted func(hostreport.TrustedRoot) (bool, string)) []*rootRow {
		rows := []*rootRow{}
		seen := map[string]*rootRow{}
		for _, store := range stores {
			for _, root := range store.Roots {
				want, from := wanted(root)
				if !want {
					continue
				}
				key := root.SHA256Fingerprint
				if key == "" {
					key = root.Subject + "|" + store.Path
				}
				if row := seen[key]; row != nil {
					row.stores = append(row.stores, store.Path)
					continue
				}
				name := root.Subject
				if root.NotACA {
					name += " (not a CA certificate: trusted only as itself)"
				}
				if len(root.TrustedFor) > 0 {
					name += " (trusted for " + strings.Join(root.TrustedFor, ", ") + ")"
				}
				for _, limit := range root.Limits {
					name += " (" + limit + ")"
				}
				key2 := root.PublicKey
				verdict := v.Of(hostreport.PartTrustedRoot, root.SHA256Fingerprint)
				cells := []string{name, keyText(key2.Algorithm, key2.Bits, key2.Curve), formatDate(root.NotAfter), rootVerdict(verdict.Classification, verdict.Reason)}
				if from != "" {
					cells = append(cells, from)
				}
				row := &rootRow{cells: cells, stores: []string{store.Path}, fingerprint: root.SHA256Fingerprint}
				seen[key] = row
				rows = append(rows, row)
			}
		}
		return rows
	}
	// write writes one table of roots; missingFrom, if given, adds a
	// last column naming the stores a root is missing from.
	write := func(title string, columns []string, rows []*rootRow, missingFrom func(*rootRow) string) {
		fmt.Fprintln(text) // a blank line between the parts, in plain text
		label(text, 2, title)
		if len(rows) == 0 {
			noteAt(text, 4, "(none found)")
			return
		}
		header := append(columns, "IN STORES")
		if missingFrom != nil {
			header = append(header, "NOT IN JAVA STORES")
		}
		table := [][]string{header}
		for _, row := range rows {
			cells := append(row.cells, strings.Join(row.stores, ", "))
			if missingFrom != nil {
				cells = append(cells, missingFrom(row))
			}
			table = append(table, cells)
		}
		headedTable(text, 4, table)
	}

	// The roots whose key fails the policy. Every root key is
	// quantum-vulnerable today (there are no post-quantum roots yet), so
	// the policy accepts sound classical ones; those listed here are weak
	// even without a quantum computer (RSA 1024 bits), so worth removing
	// now. A root is judged by its key only: its own signature is not
	// relied on. Only written when there are some.
	weak := collect(func(root hostreport.TrustedRoot) (bool, string) {
		c := v.Of(hostreport.PartTrustedRoot, root.SHA256Fingerprint).Classification
		return c == "non-compliant" || c == "unclassified", ""
	})
	if len(weak) > 0 {
		write("Non-compliant root certificates (weak keys, breakable without a quantum computer):",
			[]string{"ROOT", "KEY", "UNTIL", verdictColumn}, weak, nil)
	}

	local := collect(func(root hostreport.TrustedRoot) (bool, string) {
		switch root.Source {
		case hostreport.SourceAddedLocally:
			return true, root.AddedFrom
		case hostreport.SourceGroupPolicy, hostreport.SourceActiveDirectory:
			return true, root.Source
		}
		return false, ""
	})
	title := "Locally added root certificates:"
	if windows {
		title = "Root certificates added locally, by group policy or by Active Directory:"
	}
	// The Java stores each root added locally is missing from.
	missing := map[string][]string{} // fingerprint -> stores
	for _, store := range stores {
		for _, m := range store.MissingAddedLocally {
			missing[m.SHA256Fingerprint] = append(missing[m.SHA256Fingerprint], store.Path)
		}
	}
	var missingFrom func(*rootRow) string
	if len(missing) > 0 {
		missingFrom = func(row *rootRow) string { return strings.Join(missing[row.fingerprint], ", ") }
	}
	write(title, []string{"ROOT", "KEY", "UNTIL", verdictColumn, "FROM"}, local, missingFrom)
	if len(missing) > 0 && len(local) > 0 {
		hint := ""
		if windows {
			hint = " (such as Windows' own, with -Djavax.net.ssl.trustStoreType=Windows-ROOT)"
		}
		// Java trusts only its own cacerts file. A distribution's Java
		// links it to one rebuilt from the system's CAs (Debian's
		// /etc/ssl/certs/java/cacerts, Red Hat's extracted java/cacerts),
		// so it gets a root added locally; a Java installed by hand or
		// bundled with a program has its own copy, which nothing updates.
		noteAt(text, 4, "The NOT IN JAVA STORES column lists the Java trust stores without the root. Java trusts only its own store (cacerts): "+
			"a Java from the distribution uses one rebuilt from the system's root certificates, so it has the root, but a Java installed by hand "+
			"or bundled with a program has its own copy, which nothing updates. Java programs using these stores will not trust the root: "+
			"import it into them with keytool, or have the program use a store that has it"+hint+".")
	}

	if len(refused) > 0 {
		fmt.Fprintln(text) // a blank line between the parts, in plain text
		label(text, 2, "Disabled root certificates:")
		rows := [][]string{}
		for _, r := range refused {
			rows = append(rows, []string{r.Path + ":", withNote(fmt.Sprintf("%d", r.Count), r.Note)})
		}
		table(text, 4, rows)
	}
}

// systemStoreName names the system's own store for the NOT IN SYSTEM
// STORE note: its path when there is one store of that kind, otherwise
// "the system store".
func systemStoreName(stores []hostreport.TrustStore) string {
	paths := []string{}
	for _, store := range stores {
		if store.Kind == hostreport.TrustStoreSystem {
			paths = append(paths, store.Path)
		}
	}
	if len(paths) == 1 {
		return "the system store (" + paths[0] + ")"
	}
	return "the system store"
}

// writeJava describes the Java installations in one table, one row each:
// what it is, whether it can use post-quantum key exchange, the policy's
// verdict (with the weaknesses its settings still allow that the policy
// refuses, as in TLS AND SSH SOFTWARE), its trust store and security
// providers. Java gets a section of its own because it has its own TLS code
// and its own trust store, whatever the system's libraries do.
//
// The table of known weaknesses (SSL 3.0, RSA key exchange and so on, and
// whether each installation's settings refuse it) is in the JSON report
// only: it is not about post-quantum readiness, and only Java had one (the
// user's choice, 2026-12-11). The weaknesses the policy refuses are named
// in the COMPLIANCE column.
func writeJava(text *document, installations []hostreport.Java, readiness *hostreport.PQReadiness, v *judgement.Report) {
	heading(text, "JAVA")
	explain(text, "Java has its own TLS code and its own list of trusted root certificate authorities, so each installation is assessed on its own.")
	if len(installations) == 0 {
		note(text, "(none found)")
		return
	}

	// Each installation's post-quantum answer, as in TLS AND SSH SOFTWARE.
	answers := map[string]string{}
	plain := map[string]string{} // the answer alone ("yes"), for sorting
	if readiness != nil {
		for _, part := range readiness.Parts {
			if part.Protocol == "TLS" {
				answers[part.Path] = withNote(answerText(part.PostQuantum), part.Why)
				plain[part.Path] = part.PostQuantum
			}
		}
	}

	// Best first, as every table: by the post-quantum answer, then the
	// policy's verdict, then the newest version (the user's choice,
	// 2026-12-11: they were in the order found). The weakness table's
	// columns follow the same order. A copy is sorted, not the report.
	installations = slices.Clone(installations)
	rank := func(j hostreport.Java) int {
		if order, known := answerOrder[plain[j.Path]]; known {
			return order
		}
		return answerOrder[hostreport.ReadyUnknown]
	}
	sort.SliceStable(installations, func(a, b int) bool {
		ja, jb := installations[a], installations[b]
		if rank(ja) != rank(jb) {
			return rank(ja) < rank(jb)
		}
		if pa, pb := policyOrder(v.Of(hostreport.PartJava, ja.Path).Classification), policyOrder(v.Of(hostreport.PartJava, jb.Path).Classification); pa != pb {
			return pa < pb
		}
		return newerVersion(ja.Version, jb.Version)
	})
	// FOLLOWS SYSTEM CRYPTO POLICY is about the machine's own crypto
	// policy (update-crypto-policies, on the Red Hat family), not
	// clavesight's: shown only where there is one, as elsewhere every
	// row would say "not applicable".
	systemPolicy := slices.ContainsFunc(installations, func(j hostreport.Java) bool {
		return j.FollowsCryptoPolicy != "" && j.FollowsCryptoPolicy != "not applicable"
	})

	header := []string{"JAVA", "POST-QUANTUM", verdictColumn, "PATH", "PACKAGE"}
	if systemPolicy {
		header = append(header, "FOLLOWS SYSTEM CRYPTO POLICY")
	}
	rows := [][]string{append(header, "TRUST STORE", "SECURITY PROVIDERS")}
	for _, j := range installations {
		version := strings.TrimSpace("Java " + j.Version)
		if about := strings.Join(nonEmpty(j.Vendor, j.ImageType), ", "); about != "" {
			version += " (" + about + ")"
		}
		packageText := "(none)"
		if j.Package != nil {
			packageText = j.Package.Name + " " + j.Package.Version
		}
		policyText := j.FollowsCryptoPolicy
		if j.CryptoPolicyHow != "" {
			policyText += ", through " + j.CryptoPolicyHow
		}
		providers := noneIfEmpty(strings.Join(j.Providers, ", "))
		if j.ProvidersNote != "" {
			providers += " (" + j.ProvidersNote + ")"
		}
		trusted := "(none)"
		if j.TrustStore != "" {
			trusted = j.TrustStore
		}
		answer := answers[j.Path]
		if answer == "" {
			answer = answerText(hostreport.ReadyUnknown)
		}
		row := []string{version, answer, javaPolicy(j, v), j.Path, packageText}
		if systemPolicy {
			row = append(row, policyText)
		}
		rows = append(rows, append(row, trusted, providers))
	}
	headedTable(text, 2, rows)
}

// newerVersion says whether version a is newer than b, comparing the
// numbers in turn ("27.0.1" is newer than "21.0.13.1", "1.8.0_481" than
// "1.8.0_471"). A version that cannot be read sorts last.
func newerVersion(a, b string) bool {
	numbers := func(v string) []int {
		result := []int{}
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
			n, _ := strconv.Atoi(part)
			result = append(result, n)
		}
		return result
	}
	na, nb := numbers(a), numbers(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] > nb[i]
		}
	}
	return len(na) > len(nb)
}

// writeDiskSearch says what the disk search covered. It comes straight
// after the summary lines, before the findings (the user's choice): it
// tells the reader what the rest of the report covers. Reports saved
// without a disk search have none.
func writeDiskSearch(text *document, d *hostreport.DiskSearch) {
	if d == nil {
		return
	}
	heading(text, "DISK SEARCH")
	explain(text, "Where the scan looked for cryptography on this machine's disks.")
	notRead := fmt.Sprintf("%d folders, %d archives", d.FoldersNotRead, d.ArchivesNotRead)
	if len(d.NotReadExamples) > 0 {
		notRead += " (the JSON report names the first " + strconv.Itoa(len(d.NotReadExamples)) + " folders)"
	}
	table(text, 2, [][]string{
		{"Searched:", fmt.Sprintf("%s (%d folders, %d files, in %.1f seconds)", strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds)},
		{"Ignored:", noneIfEmpty(strings.Join(d.Skipped, "; "))},
		{"Not readable:", notRead},
	})
}

// nonEmpty keeps the values that are not empty.
func nonEmpty(values ...string) []string {
	kept := []string{}
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// withNote adds a note in brackets after a value, if there is one.
func withNote(value, note string) string {
	if note == "" {
		return value
	}
	return value + " (" + note + ")"
}

// placeText is a part's path, with its container or image and any copies.
func placeText(part hostreport.PartGroup) string {
	text := part.Path + part.Copies()
	if part.In != "" {
		text = "[" + part.In + "] " + text
	}
	return text
}

// addressText lists the machine's addresses, marking those on networks
// inside the machine.
func addressText(m hostreport.Machine) string {
	list := []string{}
	for _, address := range m.Addresses {
		if slices.Contains(m.InternalAddresses, address) {
			address += " (inside this machine)"
		}
		list = append(list, address)
	}
	return strings.Join(list, ", ")
}

// writeDiskEncryption lists encrypted volumes and what unlocks each.
func writeDiskEncryption(text *document, d *hostreport.DiskEncryption, r *hostreport.PQReadiness, verdicts *judgement.Report) {
	if d == nil {
		return
	}
	heading(text, "DISK ENCRYPTION")
	explain(text, "Encrypted disks, and whether the way each is unlocked would stand up to a quantum computer.")
	rows := [][]string{}
	if r != nil && r.DataAtRest != "" {
		rows = append(rows, []string{"Post-quantum (disk unlock):", answerText(r.DataAtRest)})
	}
	if d.NotChecked != "" {
		table(text, 2, append(rows, []string{"Not checked:", d.NotChecked}))
		return
	}
	// How many encrypted disks there are, and how many could not be read
	// to tell, in one line: "(none found)" on its own read as if the
	// section had nothing to say.
	found := fmt.Sprintf("%d", len(d.Volumes))
	if len(d.Volumes) == 0 {
		found = "none found"
	}
	if d.DisksNotReadable == 1 {
		found += ", but 1 disk could not be read (run as root to look at it)"
	} else if d.DisksNotReadable > 1 {
		found += fmt.Sprintf(", but %d disks could not be read (run as root to look at them)", d.DisksNotReadable)
	}
	table(text, 2, append(rows, []string{"Encrypted disks:", found}))
	for _, v := range d.Volumes {
		name := v.Device + " (" + v.Format
		if v.MappedAs != "" {
			name += ", open as " + v.MappedAs
		}
		subheading(text, name+")")
		rows := [][]string{}
		if v.Unprotected {
			rows = append(rows, []string{"Protection:", "OFF: the key is stored on the disk"})
		}
		if v.Unread != "" {
			rows = append(rows, []string{"Not read:", v.Unread})
			table(text, 4, rows)
			continue
		}
		rows = append(rows, []string{"Cipher:", fmt.Sprintf("%s (%s, %d-bit key)", v.Algorithm, v.Cipher, v.KeyBits) + withVerdict(verdicts.Of(hostreport.PartDiskVolume, v.Device))})
		table(text, 4, rows)
		label(text, 4, "Unlocked by:")
		unlock := [][]string{{"METHOD", "PUBLIC-KEY?", verdictColumn, "DETAIL"}}
		for _, m := range v.Unlock {
			// Only a public-key method is judged (a passphrase is not).
			verdict := ""
			if judged := verdicts.Of(hostreport.PartDiskUnlock, hostreport.DiskUnlockItem(v.Device, m.Type)); judged.Classification != "" {
				verdict = verdictText(judged)
			}
			unlock = append(unlock, []string{m.Type, m.PublicKey, verdict, m.Detail})
		}
		headedTable(text, 6, unlock)
	}
}

// writeCertificates lists the machine's own certificates: each with its
// key, signature, where its private key is and whether it is post-quantum.
func writeCertificates(text *document, certificates []hostreport.MachineCertificate, v *judgement.Report) {
	if len(certificates) == 0 {
		return
	}
	heading(text, "MACHINE CERTIFICATES")
	explain(text, "The certificates that identify this machine, such as those of its web, mail or remote desktop servers.")
	for _, c := range certificates {
		title := c.Subject
		if c.FriendlyName != "" {
			title += " (" + c.FriendlyName + ")"
		}
		subheading(text, title)
		rows := [][]string{
			{"Store:", c.Store + " (" + certificateOwner(c) + ")"},
			{"Issuer:", c.Issuer},
			{"Valid:", formatDate(c.NotBefore) + " to " + formatDate(c.NotAfter)},
		}
		if c.Expired {
			rows[2][1] += " (expired: not judged)"
		}
		if len(c.Uses) > 0 {
			rows = append(rows, []string{"Uses:", strings.Join(c.Uses, ", ")})
		}
		// An expired certificate is not judged, nor are its issuers, though
		// another certificate may share one of them.
		judged := v
		if c.Expired {
			judged = nil
		}
		key := c.PublicKey
		rows = append(rows, []string{"Key:", keyText(key.Algorithm, key.Bits, key.Curve) + withVerdict(judged.Of(hostreport.PartMachineKey, c.SHA256Fingerprint))})
		if c.SelfSigned {
			rows = append(rows, []string{"Signature:", "self-signed"})
		} else {
			rows = append(rows, []string{"Signature:", certinfo.SignatureName(c.SignatureAlgorithm) + withVerdict(judged.Of(hostreport.PartMachineSignature, c.SHA256Fingerprint))})
		}
		for _, link := range c.Chain {
			what := "intermediate"
			if link.Root {
				what = "root"
			}
			// A root's key is judged under TRUST STORES, and its own
			// signature is not relied on; an intermediate's key and
			// signature are judged here.
			keyWords := keyText(link.PublicKey.Algorithm, link.PublicKey.Bits, link.PublicKey.Curve)
			signature := certinfo.SignatureName(link.SignatureAlgorithm)
			if !link.Root {
				keyWords += withVerdict(judged.Of(link.KeyPart(), link.SHA256Fingerprint))
				signature += withVerdict(judged.Of(hostreport.PartChainIntermediateSig, link.SHA256Fingerprint))
			}
			rows = append(rows, []string{"Issuer above:", link.Subject + " (" + what + ", key " + keyWords + ", signature " + signature + ")"})
		}
		if !c.ChainComplete && !c.SelfSigned {
			rows = append(rows, []string{"Chain:", "incomplete: the next issuer is not in this machine's stores"})
		}
		for _, s := range c.UsedBy {
			rows = append(rows, []string{"Used by:", s.Service + " (named in " + s.Config + ")" + serviceUseText(s)})
		}
		rows = append(rows, []string{"Private key:", c.KeyLocation + providerText(c.KeyProvider)})
		rows = append(rows, []string{"Post-quantum:", answerText(c.PostQuantum) + " (" + c.Why + ")"})
		table(text, 4, rows)
	}
}

// serviceUseText says whether a service was running: " - listening on 443,
// 80", " - running", " - not running", or nothing if that was not checked.
func serviceUseText(s hostreport.CertificateService) string {
	switch s.Use {
	case hostreport.UseListening:
		ports := []string{}
		for _, port := range s.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		return " - listening on " + strings.Join(ports, ", ")
	case hostreport.UseRunning:
		return " - running"
	case hostreport.UseNotSeen:
		return " - not running"
	}
	return ""
}

// providerText is " (provider)", or nothing.
func providerText(provider string) string {
	if provider == "" {
		return ""
	}
	return " (" + provider + ")"
}

// writeAuthorityKeys lists the certificate authority keys a server or client
// trusts, each with its classification.
func writeAuthorityKeys(text *document, heading string, keys []hostreport.SSHAuthorityKey, v *judgement.Report, part string) {
	if len(keys) == 0 {
		return
	}
	label(text, 4, heading)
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
		rows = append(rows, []string{who, keyText(key.Kind, key.Bits, "") + ", " + key.SHA256Fingerprint,
			verdictText(v.Of(part, hostreport.AuthorityItem(key.File, certinfo.KeyText(key.Kind, key.Bits, key.Curve))))})
	}
	namedTable(text, 6, []string{"FOR", "KEY", verdictColumn}, rows)
}

// certificateOwner says whose a certificate is: the account, or the running
// container it is in.
func certificateOwner(c hostreport.MachineCertificate) string {
	if c.Container != "" {
		return "in " + c.Container
	}
	return c.Owner
}

// upperFirst gives a phrase a capital first letter, to start a sentence.
func upperFirst(words string) string {
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}
