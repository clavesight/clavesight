package serviceconf

// Postfix's master.cf, which lists the programs Postfix runs, one for each port it
// listens on and each way it sends mail. A program can be given settings of its own,
// which take the place of those in main.cf:
//
//	submission inet n       -       n       -       -       smtpd
//	  -o smtpd_tls_security_level=encrypt
//	  -o { tls_eecdh_auto_curves = X25519MLKEM768 X25519 }
//
// Each entry has seven fields and then the program with its options. A line that
// starts with a space goes on with the entry above it, even after a comment or an
// empty line (tried with Postfix 3.10).

import (
	"net/netip"
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// PostfixProgram is one entry of master.cf.
type PostfixProgram struct {
	// Command is "smtpd", which receives mail, "smtp" and "lmtp", which send it, or
	// another, such as "tlsproxy", which does TLS for "postscreen".
	Command string

	// LocalOnly says that the entry names an address that only this machine can
	// reach. It is false for an entry that is not a port: postscreen passes
	// connections from the network to one ("smtpd pass").
	LocalOnly bool

	// Options are its own settings, the last of a name counting. A Line's
	// Values has the one value, "" for a setting to nothing.
	Options []Line
}

// maxMasterCF is the largest master.cf read.
const maxMasterCF = 1 << 20

// PostfixMaster reads the master.cf beside a main.cf, and gives its path. There are
// no programs if it cannot be read.
func PostfixMaster(root, main string) (file string, programs []PostfixProgram) {
	file = path.Join(path.Dir(main), "master.cf")
	data, err := rootfs.ReadFile(root, file, maxMasterCF)
	if err != nil {
		return file, nil
	}
	for _, entry := range masterEntries(string(data)) {
		if program, is := postfixProgram(entry); is {
			programs = append(programs, program)
		}
	}
	return file, programs
}

// masterWord is a word of an entry and the line it starts on.
type masterWord struct {
	text string
	line int
}

// masterEntries splits the file into entries, as their words. Words in braces are
// one, without the braces.
func masterEntries(text string) [][]masterWord {
	entries := [][]masterWord{}
	braces := 0 // how many are open
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			entries, braces = append(entries, nil), 0
		}
		if len(entries) == 0 {
			continue // it goes on with nothing
		}
		last := &entries[len(entries)-1]
		for _, word := range strings.Fields(trimmed) {
			opens := braces > 0 || word[0] == '{'
			if braces > 0 {
				(*last)[len(*last)-1].text += " " + word
			} else {
				*last = append(*last, masterWord{text: word, line: i + 1})
			}
			if !opens {
				continue // "${name}" in a plain word is no group
			}
			braces = max(0, braces+strings.Count(word, "{")-strings.Count(word, "}"))
			if own := &(*last)[len(*last)-1]; braces == 0 {
				own.text = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(own.text, "{"), "}"))
			}
		}
	}
	return entries
}

// postfixProgram reads one entry.
func postfixProgram(entry []masterWord) (program PostfixProgram, is bool) {
	const fields = 7 // before the program
	if len(entry) <= fields {
		return PostfixProgram{}, false
	}
	program = PostfixProgram{Command: entry[fields].text}
	// "25", "smtp", "127.0.0.1:25" or "[::1]:25".
	if i := strings.LastIndex(entry[0].text, ":"); i > 0 && entry[1].text == "inet" {
		host := strings.Trim(entry[0].text[:i], "[]")
		address, err := netip.ParseAddr(host)
		program.LocalOnly = host == "localhost" || err == nil && address.IsLoopback()
	}
	arguments := entry[fields+1:]
	for i := 0; i < len(arguments); i++ {
		word := arguments[i]
		option, found := strings.CutPrefix(word.text, "-o")
		if !found {
			continue // "-v"
		}
		if option == "" {
			if i++; i == len(arguments) {
				break
			}
			option = arguments[i].text
		}
		if name, value, found := strings.Cut(option, "="); found {
			program.Options = append(program.Options, Line{Word: strings.ToLower(strings.TrimSpace(name)),
				Values: []string{strings.TrimSpace(value)}, Number: arguments[i].line})
		}
	}
	return program, true
}

// The settings of PostfixProgram.Options that name certificates and their keys.
var (
	postfixCertificates = map[string]string{"smtpd_tls_cert_file": "smtpd_tls_key_file", "smtpd_tls_eccert_file": "smtpd_tls_eckey_file",
		"smtpd_tls_dcert_file": "smtpd_tls_dkey_file", "smtp_tls_cert_file": "smtp_tls_key_file",
		"lmtp_tls_cert_file": "lmtp_tls_key_file", "tlsproxy_tls_cert_file": "tlsproxy_tls_key_file"}
	postfixChains = []string{"smtpd_tls_chain_files", "smtp_tls_chain_files", "lmtp_tls_chain_files", "tlsproxy_tls_chain_files"}
)

// PostfixCertificates gives the certificates that master.cf names for one program.
// Those of main.cf are read as lines.
func PostfixCertificates(root string) []NamedCertificate {
	found := []NamedCertificate{}
	for _, config := range Postfix.Open(root) {
		file, programs := PostfixMaster(root, config.Main)
		for _, program := range programs {
			values := map[string]string{}
			for _, option := range program.Options {
				values[option.Word] = option.Values[0]
			}
			for _, option := range program.Options {
				name := option.Values[0]
				if key, is := postfixCertificates[option.Word]; is && path.IsAbs(name) && name == values[option.Word] {
					found = append(found, NamedCertificate{Config: file, Certificate: name, Key: values[key]})
				}
			}
			for _, setting := range postfixChains {
				for _, name := range strings.FieldsFunc(values[setting], func(r rune) bool { return r == ',' || r == ' ' }) {
					if path.IsAbs(name) {
						found = append(found, NamedCertificate{Config: file, Certificate: name})
					}
				}
			}
		}
	}
	return found
}
