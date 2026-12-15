package output

// The host report's long-lived keys: the software-signing keys
// (host/hostscan/signingkeys.go: the package managers', Secure Boot's and
// the kernel's), and the keys that can log in to the SSH server
// (authorizedkeys.go).

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// writeSigningKeys lists the package-signing keys.
func writeSigningKeys(text *document, report *hostreport.Report) {
	if len(report.SigningKeys) == 0 && len(report.UnsignedRepositories) == 0 {
		return
	}
	heading(text, "PACKAGE-SIGNING KEYS")
	explain(text, "The keys the package manager trusts to sign the packages it installs. Whoever holds one can have "+
		"software of their choosing installed, and they last for years. Only the publisher (the distribution or "+
		"vendor) can replace one with a post-quantum key. Expired and revoked keys are listed but not judged.")
	rows := [][]string{}
	for _, k := range report.SigningKeys {
		key := "not known: " + k.NotRead
		if k.Algorithm != "" {
			key = keyText(k.Algorithm, k.Bits, k.Curve)
			if k.NotRead != "" {
				key += " (" + k.NotRead + ")"
			}
		}
		name := k.Name
		if k.Subkey {
			name = "signing subkey of " + name
		}
		expires := "never"
		switch {
		case k.Algorithm == "":
			expires = ""
		case !k.Expires.IsZero():
			expires = formatDate(k.Expires)
		}
		judged := report.Verdicts.Of(hostreport.PartSigningKey, hostreport.SigningKeyItem(k, certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)))
		verdict := signingVerdict(judged.Classification, judged.Reason)
		switch {
		case k.Revoked:
			verdict = notAssessed("revoked")
		case k.Expired:
			verdict = notAssessed("expired")
			expires += " (expired)"
		}
		rows = append(rows, []string{k.Manager, key, name, shortFingerprint(k.Fingerprint), expires, trustedByText(k.TrustedBy), verdict})
	}
	namedTable(text, 2, []string{"MANAGER", "KEY", "NAME", "KEY ID", "EXPIRES", "FOUND IN", verdictColumn}, rows)
	if len(report.UnsignedRepositories) > 0 {
		note(text, "Repositories whose packages are not checked at all (no signature_type): "+
			strings.Join(report.UnsignedRepositories, ", ")+".")
	}
}

// writeSecureBoot lists Secure Boot's state and keys.
func writeSecureBoot(text *document, s *hostreport.SecureBootReport, v *judgement.Report) {
	if s == nil {
		return
	}
	heading(text, "SECURE BOOT")
	explain(text, "The keys the firmware trusts to start the machine: PK (the machine owner's, usually its maker), KEK "+
		"(may change the lists), db (boot software must be signed by one of these) and, on Linux, shim's Machine Owner Keys "+
		"(MokListRT). The firmware does not check end dates, so certificates past theirs still work, and are judged.")
	state := "Secure Boot: " + s.State
	if s.Note != "" {
		state += " (" + s.Note + ")"
	}
	line(text, 2, state)
	if len(s.Keys) > 0 {
		rows := [][]string{}
		for _, k := range s.Keys {
			subject, key, validTo, verdict := "not read: "+k.NotRead, "", "", ""
			if k.NotRead == "" {
				subject = commonNameOf(k.Subject)
				if k.Kind == "RSA-2048" {
					subject = "a bare RSA key, no certificate"
				}
				key = keyText(k.PublicKey.Algorithm, k.PublicKey.Bits, k.PublicKey.Curve)
				if !k.NotAfter.IsZero() {
					validTo = formatDate(k.NotAfter)
					if k.PastNotAfter {
						validTo += " (passed)"
					}
				}
				judged := v.Of(hostreport.PartSecureBootKey, hostreport.SecureBootItem(k.Variable, k.SHA256Fingerprint))
				verdict = signingVerdict(judged.Classification, judged.Reason)
			}
			rows = append(rows, []string{k.Variable, k.Owner, subject, key, validTo, verdict})
		}
		namedTable(text, 2, []string{"LIST", "OWNER", "SUBJECT", "KEY", "VALID TO", verdictColumn}, rows)
	}
	counts := []string{}
	if s.AllowedHashes > 0 {
		counts = append(counts, fmt.Sprintf("%d boot programs allowed by their hash (db)", s.AllowedHashes))
	}
	if s.RefusedHashes > 0 {
		counts = append(counts, fmt.Sprintf("%d boot programs refused by their hash (dbx)", s.RefusedHashes))
	}
	if s.RefusedCertificates > 0 {
		counts = append(counts, fmt.Sprintf("%d certificates refused (dbx)", s.RefusedCertificates))
	}
	if len(counts) > 0 {
		note(text, strings.Join(counts, "; ")+".")
	}
}

// signingVerdict is a signing key's classification. Like a root's, the
// reason is shown only when it needs attention: every sound key has the
// same long reason (the publisher must move).
func signingVerdict(classification, reason string) string {
	if classification == "" {
		return ""
	}
	return rootVerdict(classification, reason)
}

// shortFingerprint is the last 16 hexadecimal digits of an OpenPGP
// fingerprint (the "long key ID" gpg shows), or the whole of a shorter
// one.
func shortFingerprint(fingerprint string) string {
	if len(fingerprint) == 40 { // OpenPGP version 4
		return fingerprint[24:]
	}
	if len(fingerprint) == 64 && strings.ToUpper(fingerprint) == fingerprint { // OpenPGP version 6: the first 16
		return fingerprint[:16]
	}
	if len(fingerprint) > 16 { // pkg's SHA-256 fingerprint
		return fingerprint[:16] + "…"
	}
	return fingerprint
}

// trustedByText says where a key was found, and for which repositories.
func trustedByText(sources []hostreport.KeySource) string {
	parts := []string{}
	for _, s := range sources {
		part := s.File
		switch {
		case s.AllRepositories && len(s.Repositories) == 0:
			part += " (global; no repository uses it)"
		case s.AllRepositories:
			part += " (global: " + strings.Join(s.Repositories, ", ") + ")"
		case len(s.Repositories) > 0:
			part += " (" + strings.Join(s.Repositories, ", ") + ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// writeKernelKeys shows how the Linux kernel checks its modules, and the
// keys it trusts.
func writeKernelKeys(text *document, k *hostreport.KernelKeysReport, v *judgement.Report) {
	if k == nil {
		return
	}
	heading(text, "KERNEL MODULE SIGNING")
	explain(text, "How the Linux kernel checks the modules (drivers) it loads, and the keys in its keyrings: built into "+
		"the kernel, added later, the Machine Owner Keys (.machine), the firmware's (.platform) and those for file "+
		"signatures (.ima). A key that signs modules can put code into the running kernel. The kernel does not show "+
		"the size of its RSA keys.")
	signatures := "Module signatures: " + k.ModuleSignatures
	if k.RequiredBy != "" {
		signatures += " (by " + k.RequiredBy + ")"
	}
	if k.Hash != "" {
		hash := v.Of(hostreport.PartKernelHash, k.Hash)
		signatures += "; signed with " + k.Hash + ": " + classText(hash.Classification, extraReasons(hash.Reason))
	}
	line(text, 2, signatures+" (kernel "+k.Kernel+")")
	if len(k.Keys) > 0 {
		rows := [][]string{}
		for _, key := range k.Keys {
			algorithm := keyText(key.Algorithm, key.Bits, key.Curve)
			if key.Algorithm == "RSA" && key.Bits == 0 {
				algorithm += " (size not shown by the kernel)"
			}
			judged := v.Of(hostreport.PartKernelKey, hostreport.KernelKeyItem(key.Keyring, key.Name, certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)))
			rows = append(rows, []string{key.Keyring, key.Name, algorithm, signingVerdict(judged.Classification, judged.Reason)})
		}
		namedTable(text, 2, []string{"KEYRING", "NAME", "KEY", verdictColumn}, rows)
	}
	notes := []string{}
	if k.Refused > 0 {
		notes = append(notes, fmt.Sprintf("%d keys or hashes refused (.blacklist)", k.Refused))
	}
	if k.Note != "" {
		notes = append(notes, k.Note)
	}
	if len(notes) > 0 {
		note(text, strings.Join(notes, "; ")+".")
	}
}

// writeAuthorizedKeys shows the keys that can log in to an SSH server:
// the poor ones by user, the rest only counted.
func writeAuthorizedKeys(text *document, a *hostreport.AuthorizedKeys, v *judgement.Report) {
	if a == nil || (a.Keys == 0 && a.NotRead == 0 && a.Command == "") {
		return
	}
	label(text, 4, "Keys that can log in (authorized keys):")
	counts := []string{}
	for _, kind := range a.Kinds {
		counts = append(counts, fmt.Sprintf("%d %s", kind.Count, kind.Key))
	}
	summary := wording.Count(a.Keys, "key") + " for " + wording.Count(a.Users, "user")
	if len(counts) > 0 {
		summary += ": " + strings.Join(counts, ", ")
	}
	line(text, 6, summary+". Files: "+a.Files+".")
	if poor := a.PoorKeys(v); len(poor) > 0 {
		rows := [][]string{}
		for _, k := range poor {
			lines := []string{}
			for _, n := range k.Lines {
				lines = append(lines, fmt.Sprint(n))
			}
			judged := v.Of(hostreport.PartPoorAuthorized, k.Key)
			rows = append(rows, []string{k.User, fmt.Sprintf("%d × %s", len(k.Lines), k.Key),
				k.File + " (line " + strings.Join(lines, ", ") + ")", classText(judged.Classification, extraReasons(judged.Reason))})
		}
		namedTable(text, 6, []string{"USER", "POOR KEYS", "WHERE", verdictColumn}, rows)
	}
	if len(a.Authorities) > 0 {
		rows := [][]string{}
		for _, k := range a.Authorities {
			judged := v.Of(hostreport.PartAuthorizedAuthority, k.Key)
			rows = append(rows, []string{k.User, k.Key, fmt.Sprintf("%s (line %d)", k.File, k.Line), rootVerdict(judged.Classification, judged.Reason)})
		}
		label(text, 6, "Certificate authorities trusted for logging in (cert-authority lines):")
		namedTable(text, 8, []string{"USER", "AUTHORITY KEY", "WHERE", verdictColumn}, rows)
	}
	notes := []string{"Only keys the policy rejects for a reason other than being quantum-vulnerable are listed by user: " +
		"every SSH key in use today is quantum-vulnerable, and OpenSSH has no post-quantum key type for logging in yet"}
	if a.NotRead > 0 {
		notes = append(notes, "the key files of "+wording.Count(a.NotRead, "user")+" could not be read (run as root)")
	}
	if a.Command != "" {
		notes = append(notes, "more keys come from AuthorizedKeysCommand ("+a.Command+"), which is not run, so they are not known")
	}
	noteAt(text, 6, strings.Join(notes, "; ")+".")
}
