package sysconfig

// The OpenSSH settings that say which signature algorithms are accepted, so
// which kinds of key: for logging in, for a server to prove itself, and for a
// certificate authority. sshd_config and ssh_config are read for them in the
// same way, and for two more settings that decide about keys: RequiredRSASize and
// HostbasedAuthentication.

import "strings"

// SSHList is a setting that holds a list of algorithms (or a number or "yes", for the
// two others).
type SSHList struct {
	// Value is as written for every connection, and File where it is; both
	// are "" if there is none.
	Value, File string

	// ForSome is true if a Host or Match block sets it for some connections.
	ForSome bool
}

// SSHSignatures are such settings by name, spelt as in OpenSSH's manual. The
// server's HostKeyAlgorithms is not among them (see SSHDConfig).
type SSHSignatures map[string]SSHList

// The names, but for HostKeyAlgorithms.
const (
	PubkeyAccepted = "PubkeyAcceptedAlgorithms"
	CASignature    = "CASignatureAlgorithms"
	hostKeyList    = "HostKeyAlgorithms"

	// HostbasedAccepted is the list for logging in with a machine's host key, which
	// has an effect only with HostbasedAuthentication on. It is off by default.
	HostbasedAccepted       = "HostbasedAcceptedAlgorithms"
	HostbasedAuthentication = "HostbasedAuthentication"

	// RequiredRSASize is the fewest bits an RSA key may have, from OpenSSH 9.1.
	RequiredRSASize = "RequiredRSASize"
)

// signatureSetting gives the name of the setting that a keyword in small
// letters is, or "". (OpenSSH before 8.5 had another name for one, which later
// releases still take.)
func signatureSetting(keyword string) string {
	switch keyword {
	case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
		return PubkeyAccepted
	case "casignaturealgorithms":
		return CASignature
	case "hostbasedacceptedalgorithms", "hostbasedacceptedkeytypes", "hostbasedkeytypes": // the last is a client's
		return HostbasedAccepted
	case "hostbasedauthentication":
		return HostbasedAuthentication
	case "requiredrsasize", "rsaminsize": // the second is Red Hat's, from before OpenSSH had it
		return RequiredRSASize
	}
	return ""
}

// set records a value for every connection unless there is one: the first wins.
func (s *SSHSignatures) set(name string, value SSHList) {
	list := (*s)[name]
	if value.Value == "" || list.Value != "" {
		return
	}
	list.Value, list.File = value.Value, value.File
	s.put(name, list)
}

// Replace sets a value for every connection in place of any there is.
func (s *SSHSignatures) Replace(name, value, file string) {
	list := (*s)[name]
	list.Value, list.File = value, file
	s.put(name, list)
}

// HostbasedOn says whether HostbasedAuthentication is on, for some connections at least.
func (s SSHSignatures) HostbasedOn() bool {
	set := s[HostbasedAuthentication]
	return set.ForSome || strings.EqualFold(set.Value, "yes")
}

// setInBlock records that a block sets it to this value for some connections. Switching
// off what is off by default changes nothing.
func (s *SSHSignatures) setInBlock(name, value string) {
	if value != "" && !(name == HostbasedAuthentication && strings.EqualFold(value, "no")) {
		s.setForSome(name)
	}
}

func (s *SSHSignatures) setForSome(name string) {
	list := (*s)[name]
	list.ForSome = true
	s.put(name, list)
}

func (s *SSHSignatures) put(name string, list SSHList) {
	if *s == nil {
		*s = SSHSignatures{}
	}
	(*s)[name] = list
}

// afterMatch reads a line of sshd_config that follows a Match line: what is
// there wins over the value for every connection (tried with OpenSSH 10.6's
// "sshd -T -C").
func (s *SSHSignatures) afterMatch(keyword, value string) {
	if name := signatureSetting(strings.ToLower(keyword)); name != "" {
		s.setInBlock(name, value)
	}
}
