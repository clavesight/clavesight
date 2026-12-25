package openssh

// Whether a server's keys are post-quantum, for a machine's "Certificates and SSH
// keys" line. As everywhere, ready means able to do post-quantum, not that
// classical is refused, and each side answers only for what it provides:
//
//   - Host keys: the server provides them, as a web server does its certificate.
//     It is ready if it has a post-quantum one and offers it, whatever else it has.
//   - Login keys: the client provides them, so the server is ready if it accepts
//     post-quantum ones. What people have in authorized_keys does not count.
//     A server that refuses every login key has no such part: people log in some
//     other way, with no key to judge, as a machine with no certificate has no
//     answer about certificates.
//
// Every installed server that has a host key counts, running or not.
//
// Certificate authorities do not count: they are somebody else's keys.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// The parts' items: a server has one of each.
const (
	hostKeysItem  = "host keys"
	loginKeysItem = "login keys"
)

// Conclude (subject.Concluding) gives the parts about each server's keys. They
// are in use if the server is, which its own part, found before, says.
func (Server) Conclude(report *hostreport.Report, before []hostreport.PQPart) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, installed := range installedServers(report) {
		server := installed.server
		if len(server.HostKeys) == 0 && server.HostKeysUnreadable == "" {
			continue // it has never been set up, and sshd does not start without a key
		}
		part := hostreport.PQPart{Protocol: hostreport.AnswerSSHKeys, Kind: hostreport.KindSetting, Path: server.Path,
			Programs: []string{}, Ports: []int{}, UDPPorts: []int{}, ProgramPorts: []hostreport.ProgramPorts{}}
		if i := slices.IndexFunc(before, func(p hostreport.PQPart) bool {
			return p.Protocol == hostreport.AnswerSSH && p.Path == server.Path
		}); i >= 0 {
			own := before[i]
			part.Use, part.Programs, part.Ports, part.UDPPorts, part.ProgramPorts = own.Use, own.Programs, own.Ports, own.UDPPorts, own.ProgramPorts
		}
		host, login := part, part
		host.Item, host.What = hostKeysItem, "SSH server "+hostKeysItem+" ("+server.Path+")"
		host.PostQuantum, host.Why = hostKeysAnswer(report.Trust, server)
		login.Item, login.What = loginKeysItem, "SSH server "+loginKeysItem+" ("+server.Path+")"
		login.PostQuantum, login.Why = loginKeysAnswer(report.Trust, server, installed.version)
		parts = append(parts, host)
		if server.LoginKeysRefusedBy() == "" {
			parts = append(parts, login)
		}
	}
	return parts
}

// hostKeysAnswer says whether a server offers a post-quantum host key.
func hostKeysAnswer(trust judgement.Trust, server opensshreport.Server) (answer, why string) {
	classical, held, unknown := []string{}, "", server.HostKeysUnreadable
	for _, key := range server.HostKeys {
		text := certinfo.KeyText(key.Kind, int(key.Bits), key.Curve)
		_, refused := trust.Refusal(key.Algorithm.Primitives)
		switch {
		case key.Note != "":
			if unknown == "" {
				unknown = key.Path + ".pub"
			}
		case refused:
			held = judgement.NotTrusted([]string{text})
		case !trust.HasSignature(key.Algorithm.Primitives):
			if !slices.Contains(classical, text) {
				classical = append(classical, text)
			}
		case key.NotOffered:
			held = "`" + hostKeyList + "` leaves out the " + text + " key"
		default:
			return hostreport.ReadyYes, "offers a post-quantum key, " + text
		}
	}
	switch {
	case unknown != "":
		return hostreport.ReadyUnknown, "could not read " + unknown
	case held != "":
		return hostreport.ReadyNo, held
	}
	return hostreport.ReadyNo, "only classical: " + strings.Join(classical, ", ")
}

// loginKeysAnswer says whether a server lets people log in with a post-quantum key.
func loginKeysAnswer(trust judgement.Trust, server opensshreport.Server, version string) (answer, why string) {
	if _, refused := trust.Refusal(sshreport.HostKeyAlgorithmPrimitives(sshkey.MLDSA44Ed25519)); refused {
		return hostreport.ReadyNo, judgement.NotTrusted([]string{sshkey.MLDSA44Ed25519})
	}
	answer, why, _ = acceptsPostQuantum(version, server.WindowsBuild, server.Unreadable, server.SignatureSettings, pubkeyList)
	return answer, why
}

// acceptsPostQuantum says whether the settings named let post-quantum keys in, why
// or why not, and which of them leave them out. settings is nil in a report saved
// before they were read.
func acceptsPostQuantum(version string, windowsBuild bool, unreadable string, settings []opensshreport.SignatureSetting, names ...string) (answer, why string, blocking []string) {
	known := vercmp.Readable(version)
	if known && !vercmp.AtLeast(version, 10, 6) {
		return hostreport.ReadyNo, "post-quantum keys need OpenSSH 10.6 or later", nil
	}
	switch {
	case unreadable != "":
		return hostreport.ReadyUnknown, "could not read " + unreadable, nil
	case settings == nil:
		return hostreport.ReadyUnknown, "saved by a version of Clavesight that did not read the settings for it", nil
	}
	forSome := ""
	for _, name := range names {
		s, set := settingNamed(settings, name)
		switch {
		case !set || ListAllows(s.Setting, sshkey.MLDSA44Ed25519, InDefaultKeys(sshkey.MLDSA44Ed25519, version)):
		case s.ForSome:
			forSome = name
		default:
			blocking = append(blocking, "`"+name+"`")
		}
	}
	switch {
	case len(blocking) > 0:
		return hostreport.ReadyNo, "post-quantum keys are left out by " + strings.Join(blocking, " and "), blocking
	case forSome != "":
		return hostreport.ReadyUnknown, "`" + forSome + "` leaves out post-quantum keys, but is set differently for some connections", nil
	case !known:
		return hostreport.ReadyUnknown, "the version is not known", nil
	case windowsBuild:
		// Microsoft's build has been behind others, so its version does not say.
		return hostreport.ReadyUnknown, "not known for Microsoft's OpenSSH", nil
	}
	return hostreport.ReadyYes, "accepts " + sshkey.MLDSA44Ed25519, nil
}

var _ subject.Concluding = Server{}
