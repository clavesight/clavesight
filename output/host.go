package output

// This file writes the text form of a host report: a scan of the machine
// clavesight ran on ("clavesight host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/host/hostscan"
)

// WriteHostText writes one host report as plain text.
func WriteHostText(w io.Writer, report *hostscan.Report) error {
	var text bytes.Buffer
	m := report.Machine

	fmt.Fprintln(&text, "CLAVESIGHT HOST REPORT")
	fmt.Fprintln(&text, strings.Repeat("=", 22))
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
		packageManager = "(none supported found)"
	}
	rows := [][]string{{"Machine:", m.HostName}}
	if machineID != "" {
		rows = append(rows, []string{"Machine ID:", machineID})
	}
	rows = append(rows,
		[]string{"System:", operatingSystem},
		[]string{"Architecture:", m.Architecture},
		[]string{"Addresses:", orNone(addressText(m))},
		[]string{"Administrator:", m.Administrator},
		[]string{"FIPS mode:", report.FIPSMode},
		[]string{"Packages from:", packageManager},
		[]string{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		[]string{"Policy:", policyText(report.Policy)},
	)
	if chip := report.TPM; chip != nil {
		value := strings.TrimPrefix(chip.String(), "TPM ")
		if chip.Note != "" {
			value += " (" + chip.Note + ")"
		}
		rows = append(rows, []string{"TPM:", value})
	}
	table(&text, 0, rows)

	writePQReadiness(&text, report.PQReadiness, report.Running)
	writeDiskEncryption(&text, report.DiskEncryption)
	writeList(&text, "NON-COMPLIANT FINDINGS", report.NonCompliant)
	writeList(&text, "NOT COVERED BY THE POLICY", report.NotCoveredByPolicy)

	writeHostLibraries(&text, report.Libraries)
	writeHostPackages(&text, report.PackageManager, report.Packages)
	if report.CryptoPolicy != nil {
		writeCryptoPolicy(&text, report.CryptoPolicy)
	}
	writeSSHServers(&text, report.SSHServers)
	writeSSHClients(&text, report.SSHClients)
	if report.SChannel != nil {
		writeSChannel(&text, report.SChannel)
	}
	if report.DotNet != nil {
		writeDotNet(&text, report.DotNet)
	}
	if report.WindowsCrypto != nil {
		writeWindowsCrypto(&text, report.WindowsCrypto)
	}
	writeOpenSSLConfigs(&text, report.OpenSSLConfigs)
	writeTrustStores(&text, report.TrustStores, report.RefusedCAs)
	writeCertificates(&text, report.Certificates)
	writeJava(&text, report.Java)
	if report.DiskSearch != nil {
		writeGoPrograms(&text, report.GoPrograms)
		writeDotNetPrograms(&text, report.DotNetPrograms)
		writeJavaLibraries(&text, report.JavaLibraries)
		writeDiskSearch(&text, report.DiskSearch)
	}

	writeList(&text, "NOTES", report.Notes)
	writeList(&text, "PROBLEMS", report.Problems)

	return writeOut(w, &text)
}

// writeHostLibraries lists the libraries: one line each with name,
// version, classification and file, then a line with its package and what
// it can do.
func writeHostLibraries(text *bytes.Buffer, libraries []hostscan.Library) {
	heading(text, "CRYPTOGRAPHIC LIBRARIES")
	if len(libraries) == 0 {
		fmt.Fprintln(text, "  (none found)")
		return
	}
	rows := [][]string{}
	for _, library := range libraries {
		classification := classText(library.Classification, library.Reason)
		if library.Classification == "" {
			classification = "(not assessed by the policy)"
		}
		rows = append(rows, []string{library.Name, orNone(library.UpstreamVersion), library.Path, classification})
	}
	table(text, 2, rows)

	// Details, where there are any, below the table.
	for _, library := range libraries {
		details := []string{}
		if library.Description != "" {
			details = append(details, library.Description)
		}
		if library.Package != nil {
			details = append(details, "package "+library.Package.Name+" "+library.Package.Version)
		}
		if library.FoundBy == "disk search" {
			details = append(details, "found by the disk search")
		}
		if len(library.Capabilities) > 0 {
			details = append(details, "can do: "+strings.Join(library.Capabilities, ", "))
		}
		if len(details) > 0 {
			fmt.Fprintf(text, "  %s (%s): %s\n", library.Name, library.Path, strings.Join(details, "; "))
		}
	}
}

// writeHostPackages lists the other cryptography packages installed (on
// Windows, the installed programs with cryptography of their own).
func writeHostPackages(text *bytes.Buffer, manager string, packages []hostscan.Package) {
	if len(packages) == 0 {
		return
	}
	title := "OTHER CRYPTOGRAPHY PACKAGES"
	if manager == "Windows installed programs" {
		title = "INSTALLED PROGRAMS WITH THEIR OWN CRYPTOGRAPHY"
	}
	heading(text, title)
	rows := [][]string{}
	for _, p := range packages {
		rows = append(rows, nonEmpty(p.Name, orNone(p.Version), p.Publisher))
	}
	table(text, 2, rows)
}

// writeDotNet shows the .NET Framework's TLS settings.
func writeDotNet(text *bytes.Buffer, d *hostscan.DotNetFramework) {
	heading(text, ".NET FRAMEWORK")
	versions := []string{}
	if d.Version != "" {
		versions = append(versions, d.Version)
	}
	if d.Version35 {
		versions = append(versions, "3.5")
	}
	fmt.Fprintf(text, "  Installed: %s\n", strings.Join(versions, ", "))
	shown := func(value string) string {
		if value == "" {
			return "not set"
		}
		return value
	}
	rows := [][]string{{"Runtime", "Programs", "SystemDefaultTlsVersions", "SchUseStrongCrypto"}}
	for _, s := range d.Settings {
		rows = append(rows, []string{s.Runtime, s.Programs, shown(s.SystemDefaultTLSVersions), shown(s.SchUseStrongCrypto)})
	}
	table(text, 2, rows)
}

// writeSChannel shows what Windows' own TLS allows, classified.
func writeSChannel(text *bytes.Buffer, s *hostscan.SChannel) {
	heading(text, "SCHANNEL (WINDOWS' OWN TLS)")
	fmt.Fprintf(text, "  Defaults for Windows build %d; read from the registry: %s\n", s.WindowsBuild, strings.Join(s.RegistryKeys, ", "))

	subheading(text, "Protocol versions (server / client)")
	// One row per version: both sides side by side.
	rows := [][]string{}
	for i := 0; i+1 < len(s.Protocols); i += 2 {
		server, client := s.Protocols[i], s.Protocols[i+1]
		classification := server.Classification
		reason := server.Reason
		if classification == "" {
			classification, reason = client.Classification, client.Reason
		}
		rows = append(rows, []string{server.Name, server.Status, client.Status, classText(classification, reason)})
	}
	table(text, 4, rows)
	for _, p := range s.Protocols {
		if !strings.HasPrefix(p.Setting, "Windows default") {
			fmt.Fprintf(text, "    %s (%s): %s\n", p.Name, p.Side, p.Setting)
		}
	}

	sections := []struct {
		title   string
		from    string
		entries []hostscan.SChannelEntry
	}{
		{"Cipher suites, in order", s.CipherSuitesFrom, s.CipherSuites},
		{"Groups (key exchange), in order", s.GroupsFrom, s.Groups},
		{"Signature schemes", s.SignatureSchemesFrom, s.SignatureSchemes},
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
			classification := classText(e.Classification, e.Reason)
			if e.Classification == "" {
				classification = "-"
			}
			rows = append(rows, nonEmpty(name, classification, status))
		}
		table(text, 4, rows)
	}

	subheading(text, "Smallest keys accepted")
	rows = [][]string{}
	for _, k := range s.KeySizes {
		classification := classText(k.Classification, k.Reason)
		if k.Classification == "" {
			classification = "(not assessed: no suites using it are on)"
		}
		rows = append(rows, []string{k.Name, fmt.Sprintf("%d bits", k.Bits), k.Setting, classification})
	}
	table(text, 4, rows)
	if len(s.OtherSettings) > 0 {
		subheading(text, "Other SChannel settings (shown, not applied above)")
		for _, setting := range s.OtherSettings {
			fmt.Fprintf(text, "    %s\n", setting)
		}
	}
}

// writeWindowsCrypto lists Windows' cryptography files and the
// public-key algorithms CNG offers.
func writeWindowsCrypto(text *bytes.Buffer, w *hostscan.WindowsCrypto) {
	heading(text, "WINDOWS CRYPTOGRAPHY")
	subheading(text, "System files")
	rows := [][]string{}
	for _, f := range w.SystemFiles {
		rows = append(rows, []string{f.Name, orNone(f.Version), f.Role})
	}
	table(text, 4, rows)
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
		fmt.Fprintf(text, "    Post-quantum: %s (in CNG; SChannel uses them only if its groups list names them)\n", strings.Join(w.Capabilities, ", "))
	}
}

// writeCryptoPolicy shows the system-wide crypto policy and every
// algorithm it allows, classified.
func writeCryptoPolicy(text *bytes.Buffer, policy *hostscan.CryptoPolicy) {
	heading(text, "CRYPTO POLICY: "+policy.Name)
	fmt.Fprintf(text, "  Set with update-crypto-policies; read from %s\n", orNone(strings.Join(policy.Files, ", ")))

	sections := []struct {
		title      string
		algorithms []hostscan.Algorithm
		note       string
		optional   bool
	}{
		{"TLS versions (OpenSSL)", policy.TLSVersions, "", false},
		{"TLS groups (OpenSSL)", policy.TLSGroups, policy.TLSGroupsNote, false},
		{"TLS signature schemes (OpenSSL)", policy.TLSSignatureSchemes, "", false},
		{"TLS groups (GnuTLS)", policy.GnuTLSGroups, "", true},
		{"TLS groups (NSS)", policy.NSSGroups, "", true},
		{"SSH server key exchange (OpenSSH)", policy.SSHServerKeyExchange, "", false},
		{"SSH client key exchange (OpenSSH)", policy.SSHClientKeyExchange, "", true},
		{"SSH key exchange (libssh)", policy.LibsshKeyExchange, "", true},
		{"SSH server host key algorithms (OpenSSH)", policy.SSHServerHostKeys, "", false},
	}
	for _, section := range sections {
		// The lists for the other libraries appear only where the policy
		// has a file for them (older releases have none).
		if section.optional && len(section.algorithms) == 0 {
			continue
		}
		subheading(text, section.title)
		if section.note != "" {
			fmt.Fprintf(text, "    (%s)\n", section.note)
			continue
		}
		rows := [][]string{}
		for _, a := range section.algorithms {
			rows = append(rows, []string{a.Name, classText(a.Classification, a.Reason)})
		}
		table(text, 4, rows)
	}
}

// writeSSHServers shows each OpenSSH server's key exchange setting.
func writeSSHServers(text *bytes.Buffer, servers []hostscan.SSHServer) {
	for _, server := range servers {
		heading(text, "SSH SERVER SETTINGS: "+server.Path)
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
		table(text, 2, rows)
		rows = [][]string{}
		for _, a := range server.KeyExchange {
			rows = append(rows, []string{a.Name, classText(a.Classification, a.Reason)})
		}
		for _, a := range server.HostKeyAlgorithms {
			rows = append(rows, []string{a.Name + " (host key algorithm)", classText(a.Classification, a.Reason)})
		}
		if len(rows) > 0 {
			table(text, 4, rows)
		}

		// The host keys themselves.
		rows = [][]string{}
		for _, key := range server.HostKeys {
			if key.Note != "" {
				rows = append(rows, []string{key.Path, key.Note})
				continue
			}
			description := key.Kind
			if key.Bits > 0 {
				description += fmt.Sprintf(" %d", key.Bits)
			}
			verdict := classText(key.Algorithm.Classification, key.Algorithm.Reason)
			if key.NotOffered {
				verdict += " (not offered: HostKeyAlgorithms leaves it out)"
			}
			rows = append(rows, []string{key.Path, description + " " + key.SHA256Fingerprint, verdict})
		}
		if len(rows) > 0 {
			fmt.Fprintln(text, "  Host keys:")
			table(text, 4, rows)
		}
		if server.HostKeysUnreadable != "" {
			fmt.Fprintf(text, "  (host keys may be incomplete: could not read %s)\n", server.HostKeysUnreadable)
		}

		writeAuthorityKeys(text, "Trusted user certificate authorities (TrustedUserCAKeys):", server.UserCAKeys)

		// The host certificates (HostCertificate lines).
		for _, cert := range server.HostCertificates {
			if cert.Note != "" {
				fmt.Fprintf(text, "  Host certificate %s: %s\n", cert.Path, cert.Note)
				continue
			}
			valid := cert.ValidAfter + " to " + cert.ValidBefore
			if cert.Expired {
				valid += " (expired)"
			}
			fmt.Fprintf(text, "  Host certificate: %s\n", cert.Path)
			table(text, 4, [][]string{
				{"Key:", keyDescription(cert.KeyKind, cert.Bits) + " " + classText(cert.Key.Classification, cert.Key.Reason)},
				{"Certificate ID:", cert.KeyID},
				{"Valid for names:", orNone(strings.Join(cert.Principals, ", "))},
				{"Valid:", valid},
				{"Signed by key:", keyDescription(cert.AuthorityKind, cert.AuthorityBits) + ", " + cert.AuthoritySHA256 + " " +
					classText(cert.Authority.Classification, cert.Authority.Reason)},
			})
		}
	}
}

// writeSSHClients shows each OpenSSH client's key exchange setting, and the
// settings that apply only to some hosts.
func writeSSHClients(text *bytes.Buffer, clients []hostscan.SSHClient) {
	for _, client := range clients {
		heading(text, "SSH CLIENT SETTINGS: "+client.Path)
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
		table(text, 2, rows)
		rows = [][]string{}
		for _, a := range client.KeyExchange {
			rows = append(rows, []string{a.Name, classText(a.Classification, a.Reason)})
		}
		if len(rows) > 0 {
			table(text, 4, rows)
		}
		writeAuthorityKeys(text, "Trusted host certificate authorities (@cert-authority):", client.HostAuthorities)
		if len(client.UserIncludes) > 0 {
			fmt.Fprintln(text, "  Not read (a user's own files): "+strings.Join(client.UserIncludes, ", "))
		}
		if len(client.Overrides) > 0 {
			fmt.Fprintln(text, "  Only for some hosts:")
			rows = [][]string{}
			for _, o := range client.Overrides {
				ready := "no post-quantum key exchange named"
				if o.PostQuantum {
					ready = "names a post-quantum key exchange"
				}
				rows = append(rows, []string{o.File, o.Condition, o.Value, ready})
			}
			table(text, 4, rows)
		}
	}
}

// versionedProgram is the sshd program with its version, if known.
func versionedProgram(server hostscan.SSHServer) string {
	if server.Version == "" {
		return server.Program + " (version not known)"
	}
	return server.Program + " (OpenSSH " + server.Version + ")"
}

// writeOpenSSLConfigs describes each openssl.cnf.
func writeOpenSSLConfigs(text *bytes.Buffer, configs []hostscan.OpenSSLConfig) {
	for _, config := range configs {
		heading(text, "OPENSSL CONFIGURATION: "+config.Path)
		usesPolicy := "no"
		if config.UsesCryptoPolicy {
			usesPolicy = "yes"
		}
		rows := [][]string{
			{"Used by:", strings.Join(config.Libraries, ", ")},
			{"Uses the crypto policy:", usesPolicy},
			{"Providers switched on:", orNone(strings.Join(config.Providers, ", "))},
		}
		if len(config.AutomaticProviders) > 0 {
			rows = append(rows, []string{"Loaded automatically:", strings.Join(config.AutomaticProviders, ", ") +
				" (the system is in FIPS mode, and this OpenSSL then loads them itself and uses only the fips provider's algorithms)"})
		}
		rows = append(rows,
			[]string{"Includes:", orNone(strings.Join(config.Includes, ", "))},
			[]string{"Own TLS settings:", orNone(strings.Join(config.Settings, "; "))})
		table(text, 2, rows)
	}
}

// trustStoreNote says where a Java's list of trusted CAs is described.
func trustStoreNote(store string) string {
	if store == "" {
		return " (no cacerts found)"
	}
	return " (see TRUST STORES)"
}

// writeTrustStores summarises each trust store in a few lines, then lists
// only the roots that need attention (non-compliant, or not covered by
// the policy) and those added locally: the full lists, in the JSON, are
// long and mostly the same on every machine.
func writeTrustStores(text *bytes.Buffer, stores []hostscan.TrustStore, refused []hostscan.RefusedCAs) {
	if len(stores) == 0 && len(refused) == 0 {
		return
	}
	heading(text, "TRUST STORES (ROOT CERTIFICATE AUTHORITIES TRUSTED)")
	if len(stores) == 0 {
		fmt.Fprintln(text, "  (none found)")
	}
	for _, store := range stores {
		subheading(text, store.Path+" ("+store.Kind+")")
		count := fmt.Sprintf("%d", len(store.Roots))
		if store.AddedLocally > 0 {
			count += fmt.Sprintf(", %d of them added locally", store.AddedLocally)
		}
		leftOut := []string{}
		if store.ExpiredLeftOut > 0 {
			leftOut = append(leftOut, fmt.Sprintf("%d expired", store.ExpiredLeftOut))
		}
		if store.NotSelfSignedLeftOut > 0 {
			leftOut = append(leftOut, fmt.Sprintf("%d not self-signed (not roots)", store.NotSelfSignedLeftOut))
		}
		if len(leftOut) > 0 {
			count += "; left out: " + strings.Join(leftOut, ", ")
		}
		rows := [][]string{{"Roots:", count}}
		if len(store.AlsoAt) > 0 {
			rows = append(rows, []string{"Same list at:", strings.Join(store.AlsoAt, ", ")})
		}
		if len(store.UsedBy) > 0 {
			rows = append(rows, []string{"Default for:", strings.Join(store.UsedBy, ", ")})
		}
		if store.Note != "" {
			rows = append(rows, []string{"Note:", store.Note})
		}
		table(text, 4, rows)

		attention, local := [][]string{}, [][]string{}
		for _, root := range store.Roots {
			key := root.PublicKey
			row := []string{root.Subject, keyText(key.Algorithm, key.Bits, key.Curve),
				"until " + root.NotAfter.Format("2006-01-02"), classText(key.Classification, key.Reason)}
			if root.NotACA {
				row[0] += " (not a CA certificate: trusted only as itself)"
			}
			if len(root.TrustedFor) > 0 {
				row[0] += " (trusted for " + strings.Join(root.TrustedFor, ", ") + ")"
			}
			for _, limit := range root.Limits {
				row[0] += " (" + limit + ")"
			}
			if key.Classification == "non-compliant" || key.Classification == "unclassified" || root.NotACA {
				attention = append(attention, row)
			}
			switch root.Source {
			case hostscan.SourceAddedLocally:
				local = append(local, append(row, "from "+root.AddedFrom))
			case hostscan.SourceGroupPolicy, hostscan.SourceActiveDirectory:
				local = append(local, append(row, "from "+root.Source))
			}
		}
		if len(attention) > 0 {
			fmt.Fprintln(text, "    Roots needing attention (their key's classification; a root's own signature is not relied on):")
			table(text, 6, attention)
		} else {
			fmt.Fprintln(text, "    Roots needing attention: none (the JSON report lists every root)")
		}
		if len(local) > 0 {
			fmt.Fprintln(text, "    Roots added locally (or by group policy or Active Directory):")
			table(text, 6, local)
		}
	}
	if len(refused) > 0 {
		subheading(text, "CAs refused on purpose")
		rows := [][]string{}
		for _, r := range refused {
			rows = append(rows, []string{r.Path + ":", withNote(fmt.Sprintf("%d", r.Count), r.Note)})
		}
		table(text, 4, rows)
	}
}

// writeJava describes each Java installation: what it is, whether it
// follows the crypto policy, its security providers, and which known
// weaknesses its settings refuse.
func writeJava(text *bytes.Buffer, installations []hostscan.Java) {
	if len(installations) == 0 {
		heading(text, "JAVA")
		fmt.Fprintln(text, "  (none found)")
		return
	}
	for _, j := range installations {
		heading(text, "JAVA: "+j.Path)
		classification := classText(j.Classification, j.Reason)
		if j.Classification == "" {
			classification = "(not assessed: version unknown)"
		}
		about := strings.Join(nonEmpty(j.Vendor, j.ImageType), ", ")
		version := orNone(j.Version)
		if about != "" {
			version += " (" + about + ")"
		}
		packageText := "(none: not installed from a package, or no supported package manager)"
		if j.Package != nil {
			packageText = j.Package.Name + " " + j.Package.Version
		}
		policyText := j.FollowsCryptoPolicy
		if j.CryptoPolicyHow != "" {
			policyText += ", through " + j.CryptoPolicyHow
		}
		providers := []string{}
		for i, provider := range j.Providers {
			providers = append(providers, fmt.Sprintf("%d. %s", i+1, provider))
		}
		providerText := orNone(strings.Join(providers, "  "))
		if j.ProvidersNote != "" {
			providerText += " (" + j.ProvidersNote + ")"
		}
		table(text, 2, [][]string{
			{"Version:", version},
			{"Assessment:", classification},
			{"Package:", packageText},
			{"Found by:", j.FoundBy},
			{"Can do:", withNote(orNone(strings.Join(j.Capabilities, ", ")), j.CapabilitiesNote)},
			{"Follows crypto policy:", policyText},
			{"Settings read:", orNone(strings.Join(j.SettingsFiles, ", "))},
			{"Security providers:", providerText},
			{"Trusted CAs:", orNone(j.TrustStore) + trustStoreNote(j.TrustStore)},
		})

		subheading(text, "Known weaknesses: refused by the settings?")
		rows := [][]string{}
		for _, check := range j.Checks {
			verdict := check.Status
			if check.Detail != "" {
				verdict += " (" + check.Detail + ")"
			}
			if check.Classification != "" {
				verdict += ": " + classText(check.Classification, check.Reason)
			}
			rows = append(rows, []string{check.Name, verdict})
		}
		table(text, 4, rows)

		subheading(text, "Refused in TLS (jdk.tls.disabledAlgorithms)")
		fmt.Fprintf(text, "    %s\n", orNone(strings.Join(j.TLSDisabledAlgorithms, ", ")))
		subheading(text, "Refused in certificate chains (jdk.certpath.disabledAlgorithms)")
		fmt.Fprintf(text, "    %s\n", orNone(strings.Join(j.CertPathDisabledAlgorithms, ", ")))
	}
}

// writeGoPrograms lists the Go programs found by the disk search: what
// their TLS offers by default, and the older behaviours they still allow.
func writeGoPrograms(text *bytes.Buffer, programs []hostscan.GoProgram) {
	heading(text, "GO PROGRAMS")
	if len(programs) == 0 {
		fmt.Fprintln(text, "  (none found)")
		return
	}
	for _, g := range programs {
		name := g.Path
		if g.MainModule != "" {
			name += " (" + strings.TrimSpace(g.MainModule+" "+g.Version) + ")"
		}
		subheading(text, name)
		classification := classText(g.Classification, g.Reason)
		if !g.UsesTLS {
			classification = "(not assessed: does not use crypto/tls)"
		} else if g.Classification == "" {
			classification = "(not assessed: Go version not recognised)"
		}
		packageText := "(none)"
		if g.Package != nil {
			packageText = g.Package.Name + " " + g.Package.Version
		}
		rows := [][]string{
			{"Built with:", g.GoVersion},
			{"Assessment:", classification},
			{"Package:", packageText},
			{"Can do:", orNone(strings.Join(g.Capabilities, ", "))},
			{"Cryptography modules:", orNone(strings.Join(g.CryptoModules, ", "))},
		}
		for _, check := range g.Checks {
			verdict := check.Status + " (" + check.Setting + ")"
			if check.Classification != "" {
				verdict += ": " + classText(check.Classification, check.Reason)
			}
			rows = append(rows, []string{check.Name + ":", verdict})
		}
		table(text, 4, rows)
	}
}

// writeDotNetPrograms lists the .NET Framework programs that will not use
// TLS 1.3. Those that can are not listed.
func writeDotNetPrograms(text *bytes.Buffer, programs []hostscan.DotNetProgram) {
	if len(programs) == 0 {
		return // most machines: nothing to say
	}
	heading(text, ".NET FRAMEWORK PROGRAMS THAT STAY BELOW TLS 1.3")
	for _, d := range programs {
		subheading(text, d.Path)
		table(text, 4, [][]string{
			{"Built for:", ".NET Framework " + d.Target},
			{"Why:", d.Why},
			{"Assessment:", classText(d.Classification, d.Reason)},
		})
	}
}

// writeJavaLibraries lists the cryptography libraries found inside Java
// archives.
func writeJavaLibraries(text *bytes.Buffer, libraries []hostscan.JavaLibrary) {
	heading(text, "LIBRARIES INSIDE JAVA ARCHIVES")
	if len(libraries) == 0 {
		fmt.Fprintln(text, "  (none found)")
		return
	}
	rows := [][]string{}
	for _, l := range libraries {
		where := l.Archive
		if l.Inside != "" {
			where += "!" + l.Inside
		}
		about := []string{"identified by " + l.IdentifiedBy}
		if l.Artifact != "" {
			about = append([]string{l.Artifact}, about...)
		}
		if len(l.Capabilities) > 0 {
			about = append(about, "can do: "+strings.Join(l.Capabilities, ", "))
		}
		if l.Package != nil {
			about = append(about, "package "+l.Package.Name+" "+l.Package.Version)
		}
		rows = append(rows, []string{l.Name, orNone(l.Version), where, strings.Join(about, "; ")})
	}
	table(text, 2, rows)
}

// writeDiskSearch says what the disk search covered.
func writeDiskSearch(text *bytes.Buffer, d *hostscan.DiskSearch) {
	heading(text, "DISK SEARCH")
	notRead := fmt.Sprintf("%d", d.FoldersNotRead)
	if len(d.NotReadExamples) > 0 {
		notRead += " (for example " + strings.Join(d.NotReadExamples, ", ") + ")"
	}
	table(text, 2, [][]string{
		{"Searched:", strings.Join(d.Started, ", ")},
		{"Left out:", orNone(strings.Join(d.Skipped, "; "))},
		{"Covered:", fmt.Sprintf("%d folders, %d files, in %.1f seconds", d.Folders, d.Files, d.Seconds)},
		{"Folders not readable:", notRead},
		{"Archives not readable:", fmt.Sprintf("%d", d.ArchivesNotRead)},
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

// orNone shows "(none)" for an empty value.
func orNone(value string) string {
	if value == "" {
		return "(none)"
	}
	return value
}

// withNote adds a note in brackets after a value, if there is one.
func withNote(value, note string) string {
	if note == "" {
		return value
	}
	return value + " (" + note + ")"
}

// writePQReadiness shows the post-quantum readiness summary: the answer
// for TLS and for SSH, then each part with the reason. It comes first,
// because it is what most readers want; the sections below are the
// detail behind it. Reports saved before it existed have none.
// placeText is a part's path, with its container or image and any copies.
func placeText(part hostscan.PartGroup) string {
	text := part.Path + part.Copies()
	if part.In != "" {
		text = "[" + part.In + "] " + text
	}
	return text
}

func writePQReadiness(text *bytes.Buffer, r *hostscan.PQReadiness, running *hostscan.RunningPrograms) {
	if r == nil {
		return
	}
	heading(text, "POST-QUANTUM READINESS")
	table(text, 2, [][]string{
		{"TLS (ML-KEM key exchange):", r.TLS},
		{"SSH (post-quantum key exchange):", r.SSH},
	})
	if r.DataAtRest != "" {
		table(text, 2, [][]string{{"Data at rest (disk unlock):", r.DataAtRest}})
	}
	if r.Certificates != "" {
		table(text, 2, [][]string{{"Certificates (keys, signatures and chains):", r.Certificates}})
	}
	if len(r.Images) > 0 {
		fmt.Fprintln(text, "\nContainer images, each on its own:")
		rows := [][]string{{"TLS", "SSH", "Image"}}
		for _, image := range r.Images {
			rows = append(rows, []string{image.TLS, image.SSH, image.Name})
		}
		table(text, 2, rows)
	}
	if len(r.Parts) == 0 {
		return
	}
	fmt.Fprintln(text)
	rows := [][]string{}
	// The machine's own certificates have their own section.
	shown := []hostscan.PQPart{}
	for _, part := range r.Parts {
		if part.Protocol != "Certificate" {
			shown = append(shown, part)
		}
	}
	groups := hostscan.GroupParts(shown)
	for _, part := range groups {
		rows = append(rows, []string{part.Protocol, part.What, part.PostQuantum, part.Why, placeText(part)})
	}
	table(text, 2, rows)
	if running == nil {
		return
	}

	// Which of those were in use when the scan was made.
	fmt.Fprintf(text, "\nIn use during the scan (%d running programs seen, %d not readable):\n", running.Seen, running.Hidden)
	used := [][]string{}
	for _, part := range groups {
		if part.UsedBy != "" {
			used = append(used, []string{part.Use, part.What, part.UsedBy, placeText(part)})
		}
	}
	if len(used) == 0 {
		fmt.Fprintln(text, "  none of them")
	} else {
		table(text, 2, used)
	}
	switch {
	case running.Complete:
		fmt.Fprintln(text, "Where something is in use for TLS or SSH, finds not in use do not count in that answer.")
	default:
		fmt.Fprintln(text, "Not every program could be seen (run as root or administrator), so every find counts.")
	}
	if running.Containers > 0 {
		fmt.Fprintf(text, "%d program(s) in containers or sandboxes were not looked into.\n", running.Containers)
	}
	if len(running.Replaced) > 0 {
		fmt.Fprintln(text, "\nUpdated on disk but still running the old copy (restart these):")
		rows := [][]string{}
		for _, library := range running.Replaced {
			rows = append(rows, []string{library.Path, strings.Join(library.Programs, ", ")})
		}
		table(text, 2, rows)
	}
}

// addressText lists the machine's addresses, marking those on networks
// inside the machine.
func addressText(m hostscan.Machine) string {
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
func writeDiskEncryption(text *bytes.Buffer, d *hostscan.DiskEncryption) {
	if d == nil {
		return
	}
	heading(text, "DISK ENCRYPTION")
	if d.NotChecked != "" {
		fmt.Fprintf(text, "  Not checked: %s\n", d.NotChecked)
		return
	}
	if len(d.Volumes) == 0 {
		fmt.Fprintln(text, "  (no encrypted volumes found)")
	}
	for _, v := range d.Volumes {
		name := v.Device + " (" + v.Format
		if v.MappedAs != "" {
			name += ", open as " + v.MappedAs
		}
		fmt.Fprintf(text, "  %s)\n", name)
		if v.Unprotected {
			fmt.Fprintln(text, "    PROTECTION IS OFF: the key is stored on the disk.")
		}
		if v.Unread != "" {
			fmt.Fprintf(text, "    Not read: %s\n", v.Unread)
			continue
		}
		verdict := v.Classification
		if v.Reason != "" {
			verdict += " (" + v.Reason + ")"
		}
		fmt.Fprintf(text, "    Cipher: %s (%s, %d-bit key): %s\n", v.Algorithm, v.Cipher, v.KeyBits, verdict)
		rows := [][]string{{"  Unlocked by", "Public-key?", "Detail"}}
		for _, m := range v.Unlock {
			rows = append(rows, []string{"  " + m.Type, m.PublicKey, m.Detail})
		}
		table(text, 2, rows)
	}
	if d.DisksNotReadable > 0 {
		fmt.Fprintf(text, "  %d disk(s) could not be read: run as root to look at them.\n", d.DisksNotReadable)
	}
}

// writeCertificates lists the machine's own certificates: each with its
// key, signature, where its private key is and whether it is post-quantum.
func writeCertificates(text *bytes.Buffer, certificates []hostscan.MachineCertificate) {
	if len(certificates) == 0 {
		return
	}
	heading(text, "THE MACHINE'S OWN CERTIFICATES")
	for _, c := range certificates {
		title := c.Subject
		if c.FriendlyName != "" {
			title += " (" + c.FriendlyName + ")"
		}
		subheading(text, title)
		rows := [][]string{
			{"Store:", c.Store + " (" + certificateOwner(c) + ")"},
			{"Issuer:", c.Issuer},
			{"Valid:", c.NotBefore.Format("2006-01-02") + " to " + c.NotAfter.Format("2006-01-02")},
		}
		if c.Expired {
			rows[2][1] += " (expired: not judged)"
		}
		if len(c.Uses) > 0 {
			rows = append(rows, []string{"Uses:", strings.Join(c.Uses, ", ")})
		}
		key := c.PublicKey
		rows = append(rows, []string{"Key:", keyText(key.Algorithm, key.Bits, key.Curve) + " " + classText(key.Classification, key.Reason)})
		if c.SelfSigned {
			rows = append(rows, []string{"Signature:", "self-signed"})
		} else {
			rows = append(rows, []string{"Signature:", c.SignatureAlgorithm + " " + classText(c.SignatureClass, c.SignatureReason)})
		}
		for _, link := range c.Chain {
			what := "intermediate"
			if link.Root {
				what = "root"
			}
			rows = append(rows, []string{"Issuer above:", link.Subject + " (" + what + ", key " +
				keyText(link.PublicKey.Algorithm, link.PublicKey.Bits, link.PublicKey.Curve) + ", signature " + link.SignatureAlgorithm + ")"})
		}
		if !c.ChainComplete && !c.SelfSigned {
			rows = append(rows, []string{"Chain:", "incomplete: the next issuer is not in this machine's stores"})
		}
		for _, s := range c.UsedBy {
			rows = append(rows, []string{"Used by:", s.Service + " (named in " + s.Config + ")" + serviceUseText(s)})
		}
		rows = append(rows, []string{"Private key:", c.KeyLocation + providerText(c.KeyProvider)})
		rows = append(rows, []string{"Post-quantum:", c.PostQuantum + " (" + c.Why + ")"})
		table(text, 4, rows)
	}
}

// serviceUseText says whether a service was running: " - listening on 443,
// 80", " - running", " - not running", or nothing if that was not checked.
func serviceUseText(s hostscan.CertificateService) string {
	switch s.Use {
	case hostscan.UseListening:
		ports := []string{}
		for _, port := range s.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		return " - listening on " + strings.Join(ports, ", ")
	case hostscan.UseRunning:
		return " - running"
	case hostscan.UseNotSeen:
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

// keyDescription writes a key as "RSA 3072" or "Ed25519".
func keyDescription(kind string, bits int) string {
	if bits > 0 {
		return fmt.Sprintf("%s %d", kind, bits)
	}
	return kind
}

// writeAuthorityKeys lists the certificate authority keys a server or client
// trusts, each with its classification.
func writeAuthorityKeys(text *bytes.Buffer, heading string, keys []hostscan.SSHAuthorityKey) {
	if len(keys) == 0 {
		return
	}
	fmt.Fprintln(text, "  "+heading)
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
		rows = append(rows, []string{who, keyDescription(key.Kind, key.Bits) + ", " + key.SHA256Fingerprint,
			classText(key.Algorithm.Classification, key.Algorithm.Reason)})
	}
	table(text, 4, rows)
}

// certificateOwner says whose a certificate is: the account, or the running
// container it is in.
func certificateOwner(c hostscan.MachineCertificate) string {
	if c.Container != "" {
		return "in " + c.Container
	}
	return c.Owner
}
