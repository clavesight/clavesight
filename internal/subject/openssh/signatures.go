package openssh

// Which signature algorithms OpenSSH accepts, so which kinds of key. Four
// settings say so: HostKeyAlgorithms for a server's own keys,
// PubkeyAcceptedAlgorithms for the keys people log in with,
// CASignatureAlgorithms for a certificate authority's, and
// HostbasedAcceptedAlgorithms for a machine that logs in with its own host key. A
// fifth, RequiredRSASize, refuses RSA keys that are too short. key_readiness.go says what
// they mean for a machine's answers.
//
// Tried 2026-12-25 with OpenSSH 10.4, 10.5 and 10.6 ("sshd -T", "ssh -G" and
// logging in): 10.6 accepts post-quantum keys in all three unless a list leaves
// them out. A key is then refused, whatever authorized_keys says.

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// The settings' names.
const (
	hostKeyList   = "HostKeyAlgorithms"
	pubkeyList    = "PubkeyAcceptedAlgorithms"
	authorityList = "CASignatureAlgorithms"
	hostbasedList = "HostbasedAcceptedAlgorithms" // there only if such logins are on
	rsaSize       = "RequiredRSASize"
)

// ListAllows says whether a list of algorithms, as written in a setting, allows
// one. inDefault says whether OpenSSH's own list has it, which counts if there
// is no setting, or one that starts with "+", "^" or "-".
func ListAllows(setting, name string, inDefault bool) bool {
	if setting == "" {
		return inDefault
	}
	switch names := strings.Split(strings.TrimLeft(setting, "+-^"), ","); setting[0] {
	case '-':
		return inDefault && !MatchesAny(names, name)
	case '+', '^':
		return inDefault || MatchesAny(names, name)
	default:
		return MatchesAny(names, name)
	}
}

// InDefaultKeys says whether OpenSSH's default lists of host keys and login keys
// have an algorithm: all of them but DSA from 7.0, RSA with SHA-1 from 8.8, and
// the post-quantum one before 10.6. A version that is not known counts as an
// old one for the first two.
func InDefaultKeys(name, version string) bool {
	switch name {
	case "ssh-dss":
		return !vercmp.AtLeast(version, 7, 0)
	case "ssh-rsa":
		return !vercmp.AtLeast(version, 8, 8)
	case sshkey.MLDSA44Ed25519:
		return !vercmp.Readable(version) || vercmp.AtLeast(version, 10, 6)
	}
	return true
}

// algorithmsOf lists the algorithms a kind of key can sign with, those of a
// security key too, as a report does not tell them apart. It gives none for a
// kind that is not known.
func algorithmsOf(kind, curve string) []string {
	switch kind {
	case "Ed25519":
		return []string{"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}
	case "RSA":
		return []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	case "DSA":
		return []string{"ssh-dss"}
	case sshkey.CompositeName:
		return []string{sshkey.MLDSA44Ed25519}
	case "ECDSA":
		switch curve {
		case "P-256":
			return []string{"ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"}
		case "P-384":
			return []string{"ecdsa-sha2-nistp384"}
		case "P-521":
			return []string{"ecdsa-sha2-nistp521"}
		}
	}
	return nil
}

// settingNamed gives the setting with this name, if it is set for every connection.
func settingNamed(settings []opensshreport.SignatureSetting, name string) (opensshreport.SignatureSetting, bool) {
	for _, s := range settings {
		if s.Name == name && s.Setting != "" {
			return s, true
		}
	}
	return opensshreport.SignatureSetting{}, false
}

// leavesOut says whether a setting leaves out a kind of key that this OpenSSH
// could accept without it. It does not if a block sets something else for some
// connections, or if the kind of key is not known.
func leavesOut(settings []opensshreport.SignatureSetting, name, version, kind, curve string) bool {
	s, set := settingNamed(settings, name)
	algorithms := algorithmsOf(kind, curve)
	if !set || s.ForSome || len(algorithms) == 0 {
		return false
	}
	for _, algorithm := range algorithms {
		if ListAllows(s.Setting, algorithm, InDefaultKeys(algorithm, version)) {
			return false
		}
	}
	return true
}

// notAccepted is the reason added to a key's verdict where leavesOut is true.
func notAccepted(name string) string { return "not accepted, because `" + name + "` leaves it out" }

// smallestRSA is the fewest bits that OpenSSH takes, whatever the setting says.
const smallestRSA = 1024

// tooShort says whether RequiredRSASize refuses a key. It counts for host keys and login
// keys, but not for a certificate authority's, and no block changes it for host keys, as
// sshd loads those when it starts. (Tried 2026-12-25 with 10.2: sshd does not offer the
// host key, and "refusing RSA key: Invalid key length" to somebody who logs in.)
func tooShort(settings []opensshreport.SignatureSetting, kind string, bits int, hostKey bool) bool {
	s, set := settingNamed(settings, rsaSize)
	if !set || kind != "RSA" || bits <= 0 || s.ForSome && !hostKey {
		return false
	}
	least, err := strconv.Atoi(s.Setting)
	return err == nil && least >= 0 && bits < max(least, smallestRSA)
}

// tooShortReason is the reason added to such a key's verdict: "not offered" or "not accepted".
func tooShortReason(what string) string {
	return what + ", because it is shorter than `" + rsaSize + "` allows"
}

// signatureLists are the settings that OpenSSH's clients and servers have.
var signatureLists = []string{hostKeyList, pubkeyList, authorityList}

// postQuantumKeys is the report's row on post-quantum keys in the settings named, or
// "" if there is nothing sure to say.
func postQuantumKeys(version string, windowsBuild bool, unreadable string, settings []opensshreport.SignatureSetting, names []string) string {
	answer, _, blocking := acceptsPostQuantum(version, windowsBuild, unreadable, settings, names...)
	switch {
	case len(blocking) > 0:
		return "left out by " + strings.Join(blocking, " and ") + ": add `" + sshkey.MLDSA44Ed25519 + "` to allow them"
	case answer == hostreport.ReadyNo:
		return "not possible: they need OpenSSH 10.6 or later"
	case answer == hostreport.ReadyYes:
		return "accepted (`" + sshkey.MLDSA44Ed25519 + "`)"
	}
	return ""
}

// serverSignatureSettings are all of a server's, with its HostKeyAlgorithms.
func serverSignatureSettings(server opensshreport.Server) []opensshreport.SignatureSetting {
	if server.SignatureSettings == nil {
		return nil // saved before they were read
	}
	return append([]opensshreport.SignatureSetting{{Name: hostKeyList, Setting: server.HostKeyAlgorithmsSetting}}, server.SignatureSettings...)
}

// loginKeyRows are the rows of the settings that say whether people may log in with
// keys, those that are there.
func loginKeyRows(server opensshreport.Server) [][]string {
	rows := [][]string{}
	add := func(name, value, setIn string, refuses, forSome bool) {
		switch {
		case value == "":
			return
		case refuses && forSome:
			value += " (a `Match` block may allow keys for some connections)"
		case refuses:
			value += " (nobody can log in with a key)"
		}
		rows = append(rows, []string{name + ":", value}, []string{"Set in:", setIn})
	}
	add("PubkeyAuthentication", server.PubkeyAuthentication, server.PubkeyAuthenticationSetIn,
		strings.EqualFold(server.PubkeyAuthentication, "no"), server.PubkeyAuthenticationForSome)
	add("AuthenticationMethods", server.AuthenticationMethods, server.AuthenticationMethodsSetIn,
		!opensshreport.MethodsTakeKeys(server.AuthenticationMethods), server.AuthenticationMethodsForSome)
	return rows
}

// signatureRows are the settings' rows in the report. blocks are what OpenSSH
// calls the parts for some connections.
func signatureRows(settings []opensshreport.SignatureSetting, blocks string) [][]string {
	rows := [][]string{}
	for _, s := range settings {
		text := s.Setting
		if text == "" {
			text = "not set for every connection"
		}
		if s.ForSome {
			text += " (a " + blocks + " block sets it for some connections)"
		}
		rows = append(rows, []string{s.Name + ":", text})
		if s.SetIn != "" {
			rows = append(rows, []string{"Set in:", s.SetIn})
		}
	}
	return rows
}

// ownSignatures are the settings whose algorithms are judged and listed one by
// one: not those of the crypto policy, which names the same ones for host keys,
// in its own section.
func ownSignatures(settings []opensshreport.SignatureSetting) []opensshreport.SignatureSetting {
	own := []opensshreport.SignatureSetting{}
	for _, s := range settings {
		if !strings.HasPrefix(s.SetIn, "/etc/crypto-policies/") {
			own = append(own, s)
		}
	}
	return own
}

// signatureKinds says what the algorithms of each setting are for.
var signatureKinds = map[string]string{hostKeyList: "host key", pubkeyList: "login key", authorityList: "certificate authority", hostbasedList: "host-based login"}

// judgeSignatures classifies the algorithms the settings allow. who is "SSH
// server" or "SSH client".
func judgeSignatures(c subject.Classifier, f subject.Findings, who string, settings []opensshreport.SignatureSetting) {
	for _, s := range ownSignatures(settings) {
		use := subject.UseEndEntity
		if s.Name == authorityList {
			use = subject.UseCertificateAuthorityRoot
		}
		for _, a := range s.Algorithms {
			verdict := c.ClassifyAs(subject.ProtocolSSH, use, a.Name, a.Primitives)
			f.Judge(opensshreport.PartSSHSignature, opensshreport.SignatureItem(s.Name, a.Name), verdict)
			f.Note(s.SetIn+" allows "+who+" "+signatureKinds[s.Name]+" algorithm", a.Name, verdict)
		}
	}
}

// signatureAlgorithmRows are the rows of those algorithms.
func signatureAlgorithmRows(d subject.Drawing, v *judgement.Report, settings []opensshreport.SignatureSetting) [][]string {
	rows := [][]string{}
	for _, s := range ownSignatures(settings) {
		for _, a := range s.Algorithms {
			rows = append(rows, []string{a.Name + " (" + signatureKinds[s.Name] + " algorithm)",
				d.VerdictCell(v.Of(opensshreport.PartSSHSignature, opensshreport.SignatureItem(s.Name, a.Name)))})
		}
	}
	return rows
}

// drawRefusedAuthorities says which of the trusted certificate authorities
// CASignatureAlgorithms leaves out, so that their certificates are refused.
func drawRefusedAuthorities(d subject.Drawing, settings []opensshreport.SignatureSetting, version string, keys []opensshreport.AuthorityKey) {
	refused := []string{}
	for _, key := range keys {
		if key.Note == "" && leavesOut(settings, authorityList, version, key.Kind, key.Curve) {
			refused = append(refused, key.SHA256Fingerprint)
		}
	}
	if len(refused) > 0 {
		d.NoteAt(4, "Certificates signed by these keys are not accepted, because `"+authorityList+"` leaves out their kind: "+strings.Join(refused, ", ")+".")
	}
}

// signatureAssets are the algorithms all the settings allow, for the CBOM.
func signatureAssets(settings []opensshreport.SignatureSetting) []subject.Asset {
	assets := []subject.Asset{}
	for _, s := range settings {
		for _, a := range s.Algorithms {
			assets = append(assets, subject.Algorithm{Name: a.Name, Role: subject.Signature, Primitives: a.Primitives})
		}
	}
	return assets
}

// signatureText is the settings in the machine's CBOM property.
func signatureText(settings []opensshreport.SignatureSetting) string {
	text := ""
	for _, s := range settings {
		if s.Setting != "" {
			text += "; " + s.Name + " " + s.Setting + " (set in " + s.SetIn + ")"
		}
	}
	return text
}
