package opensslsettings

// The cipher suites that openssl.cnf allows for every connection ("CipherString"), and
// those of a file that takes its place. Many programs have a list of their own, which comes
// before this one.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
)

// partCipher names the verdicts on cipher suites in the report's verdicts.
const partCipher = "openssl_setting_cipher"

// judgeCiphers judges the list of each file, once: several libraries can read one file.
func judgeCiphers(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	done := map[string]bool{}
	judge := func(file, container string, defaults []string) {
		line, list := cipherString(defaults)
		title := "OpenSSL setting `CipherString` in " + file + inContainer(container)
		if list != "" && !done[title+line] {
			done[title+line] = true
			cipherlists.Judge(cipherlists.Suites(list), partCipher, title, c, f)
		}
	}
	for _, one := range report.OpenSSLConfigs {
		line, _ := cipherString(one.DefaultSettings)
		judge(fileWith(line, one.Path, one.IncludedSettings), "", one.DefaultSettings)
	}
	for _, one := range report.RunningOpenSSLConfigs {
		line, _ := cipherString(one.DefaultSettings)
		judge(fileWith(line, one.Path, one.IncludedSettings), one.Container, one.DefaultSettings)
	}
	for _, one := range report.ContainerOpenSSLConfigs {
		judge(one.Path, one.Container, one.DefaultSettings)
	}
}

// cipherString finds the cipher list among the settings for every connection, with the
// setting as the report has it. There is none if only TLS 1.3 is allowed, which the list
// does not touch, or if the list is OpenSSL's own and changes the security level alone:
// Debian's and Ubuntu's files have had "DEFAULT@SECLEVEL=2" for years, and it allows no
// more than no setting does.
func cipherString(defaults []string) (setting, list string) {
	for _, one := range defaults {
		name, value, _ := strings.Cut(one, "=")
		value = strings.TrimSpace(value)
		switch opensslrules.SettingName(strings.TrimSpace(name)) {
		case "cipherstring":
			setting, list = one, value
		case "minprotocol":
			if value == "TLSv1.3" {
				return "", ""
			}
		}
	}
	if rest, own := strings.CutPrefix(list, "DEFAULT"); own {
		if level := strings.TrimLeft(rest, ": "); level == "" || strings.HasPrefix(level, "@SECLEVEL=") && !strings.Contains(level, ":") {
			return "", ""
		}
	}
	return setting, list
}
