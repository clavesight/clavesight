package output

// The host report's inventory of certificates and private keys found in
// files by the disk search (host/hostscan/diskcerts.go): one compact row
// each, then what was left out.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// writeCertificateFiles lists the certificates found in files.
func writeCertificateFiles(text *document, report *hostreport.Report) {
	if len(report.CertificateFiles) == 0 && len(report.FilesLeftOut) == 0 {
		return
	}
	heading(text, "CERTIFICATE FILES")
	explain(text, "Certificates found in files by the disk search: an inventory of what is on disk, beyond the certificates "+
		"the machine presents. They do not change the Certificates answer.")
	rows := [][]string{}
	for _, c := range report.CertificateFiles {
		rows = append(rows, append([]string{c.Path, c.Owner}, certificateCells(c, report.Verdicts)...))
	}
	namedTable(text, 2, []string{"PATH", "OWNER", "SUBJECT", "KEY", "SIGNATURE", "VALID TO", "PRIVATE KEY", verdictColumn}, rows)
	if len(report.FilesLeftOut) > 0 {
		parts := []string{}
		for _, left := range report.FilesLeftOut {
			parts = append(parts, fmt.Sprintf("%d %s", left.Files, left.Reason))
		}
		note(text, "Certificate and key files left out: "+strings.Join(parts, "; ")+".")
	}
}

// writeStoreCertificates lists the certificates in the machine's other
// Windows certificate stores.
func writeStoreCertificates(text *document, report *hostreport.Report) {
	if len(report.StoreCertificates) == 0 && len(report.StoreCertificatesLeftOut) == 0 {
		return
	}
	heading(text, "WINDOWS CERTIFICATE STORES")
	explain(text, "Certificates in the machine's other certificate stores (users' stores are not read): an inventory, "+
		"like CERTIFICATE FILES. They do not change the Certificates answer.")
	rows := [][]string{}
	for _, c := range report.StoreCertificates {
		subject := certificateCells(c, report.Verdicts)
		if c.FriendlyName != "" {
			subject[0] += " (" + c.FriendlyName + ")"
		}
		rows = append(rows, append([]string{c.Store}, subject...))
	}
	namedTable(text, 2, []string{"STORE", "SUBJECT", "KEY", "SIGNATURE", "VALID TO", "PRIVATE KEY", verdictColumn}, rows)
	if len(report.StoreCertificatesLeftOut) > 0 {
		parts := []string{}
		for _, left := range report.StoreCertificatesLeftOut {
			parts = append(parts, fmt.Sprintf("%d %s", left.Certificates, left.Reason))
		}
		note(text, "Certificates left out: "+strings.Join(parts, "; ")+".")
	}
}

// certificateCells are a certificate's SUBJECT, KEY, SIGNATURE, VALID TO,
// PRIVATE KEY and COMPLIANCE cells, for a certificate file or a store.
func certificateCells(c hostreport.CertificateFile, v *judgement.Report) []string {
	if c.NotRead != "" {
		return []string{"not read: " + c.NotRead, "", "", "", c.PrivateKey, ""}
	}
	subject := commonNameOf(c.Subject)
	switch {
	case c.CA && c.SelfSigned:
		subject += " (root CA)"
	case c.CA:
		subject += " (CA)"
	}
	key := ""
	if c.PublicKey != nil {
		key = keyText(c.PublicKey.Algorithm, c.PublicKey.Bits, c.PublicKey.Curve)
	}
	signature := "self-signed"
	if !c.SelfSigned {
		signature = certinfo.SignatureName(c.SignatureAlgorithm)
	}
	validTo := formatDate(c.NotAfter)
	if c.Expired {
		validTo += " (expired)"
	}
	return []string{subject, key, signature, validTo, c.PrivateKey, certificateFileVerdict(c, v)}
}

// certificateFileVerdict is a certificate's COMPLIANCE cell: its key's and
// its signature's verdicts, as one when they agree.
func certificateFileVerdict(c hostreport.CertificateFile, v *judgement.Report) string {
	if c.Expired {
		return notAssessed("expired")
	}
	if c.PublicKey == nil {
		return ""
	}
	key := v.Of(hostreport.PartCertificateFileKey, c.SHA256Fingerprint)
	signature := v.Of(hostreport.PartCertificateFileSig, c.SHA256Fingerprint)
	if c.SelfSigned || signature.Classification == "" || signature.Classification == key.Classification {
		reasons := []string{}
		for _, reason := range []string{extraReasons(key.Reason), extraReasons(signature.Reason)} {
			if reason != "" && !strings.Contains(strings.Join(reasons, "; "), reason) {
				reasons = append(reasons, reason)
			}
		}
		if c.SelfSigned {
			reasons = reasons[:min(len(reasons), 1)]
		}
		return classText(key.Classification, strings.Join(reasons, "; "))
	}
	return "key " + classText(key.Classification, extraReasons(key.Reason)) +
		"; signature " + classText(signature.Classification, extraReasons(signature.Reason))
}

// writeKeyFiles lists the private key files found.
func writeKeyFiles(text *document, keys []hostreport.KeyFile, v *judgement.Report) {
	if len(keys) == 0 {
		return
	}
	heading(text, "PRIVATE KEY FILES")
	explain(text, "Private keys found in files by the disk search, described from their public part only: the secret part "+
		"is never read. A key with its certificate beside it is shown with the certificate (CERTIFICATE FILES); "+
		"SSH servers' host keys are shown with the server.")
	rows := [][]string{}
	for _, k := range keys {
		key := "not known (encrypted)"
		if k.Algorithm != "" {
			key = keyText(k.Algorithm, k.Bits, k.Curve)
		}
		format := k.Format
		if k.DescribedFrom != "" {
			format += " (described from " + filepath.Base(k.DescribedFrom) + "; the key file was not opened)"
		}
		password := k.Encrypted
		if password == "" {
			password = "not known"
		}
		judged := v.Of(hostreport.PartKeyFile, hostreport.KeyFileItem(k.Path, certinfo.KeyText(k.Algorithm, k.Bits, k.Curve)))
		rows = append(rows, []string{k.Path, k.Owner, key, format, password, classText(judged.Classification, extraReasons(judged.Reason))})
	}
	namedTable(text, 2, []string{"PATH", "OWNER", "KEY", "FORMAT", "PASSWORD", verdictColumn}, rows)
}

// commonNameOf is a distinguished name's common name if it has one, or the
// whole name.
func commonNameOf(name string) string {
	for _, part := range strings.Split(name, ",") {
		if value, ok := strings.CutPrefix(part, "CN="); ok {
			return value
		}
	}
	if name == "" {
		return "(no subject)"
	}
	return name
}
