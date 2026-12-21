package hostreport

import ()

// The answers, for the whole machine and for each part.
const (
	ReadyYes     = "yes"
	ReadyPartly  = "partly"
	ReadyNo      = "no"
	ReadyUnknown = "unknown"
	ReadyNone    = "none" // nothing of that kind was found
)

// AnswerWord is how an answer reads in every readable report (the host
// report and the readiness report made by clavesight report): "ready", "partly",
// "not ready", "unknown" (the user's choice, 2026-12-12). The JSON report
// keeps the short values above, which programs reading it rely on.
func AnswerWord(answer string) string {
	switch answer {
	case ReadyYes:
		return "ready"
	case ReadyNo:
		return "not ready"
	case ReadyNone:
		return "none found"
	}
	return answer // partly, unknown
}

// PQReadiness is the summary. TLS and SSH are answered separately: a
// machine can be ready for one and not the other.
type PQReadiness struct {
	// Images judges each container image on its own (containers.go).
	Images []ImageReadiness `json:"images"`

	TLS string `json:"tls"`
	SSH string `json:"ssh"`

	// DataAtRest answers for encrypted volumes (diskcrypt.go): "yes" means
	// no volume can be unlocked using public-key cryptography. "" where
	// not looked for.
	DataAtRest string `json:"data_at_rest,omitempty"`

	// VPN answers for the machine's VPN settings (vpn.go): "yes" means
	// every IPsec connection requires ML-KEM and every WireGuard tunnel
	// has a pre-shared key on every peer. It counts towards "harvest now,
	// decrypt later" with TLS and SSH, as it is the same question. ""
	// where no VPN settings were found.
	VPN string `json:"vpn,omitempty"`

	// Certificates answers for the machine's own certificates
	// (certificates.go): "yes" means every certificate's key, signature
	// and chain is post-quantum. It is separate from TLS and SSH, and
	// "" where certificates are not looked for.
	Certificates string   `json:"certificates,omitempty"`
	Parts        []PQPart `json:"parts"`

	// Other holds the answers that have no field above, by the Protocol of
	// their parts: a check added later keeps its answer here.
	Other map[string]string `json:"other_answers,omitempty"`
}

// SetAnswer sets the machine's summary answer for a protocol named as a
// part's Protocol ("VPN").
func (r *PQReadiness) SetAnswer(protocol, answer string) {
	switch protocol {
	case "TLS":
		r.TLS = answer
	case "SSH":
		r.SSH = answer
	case "VPN":
		r.VPN = answer
	case "Disk":
		r.DataAtRest = answer
	case "Certificate":
		r.Certificates = answer
	default:
		if r.Other == nil {
			r.Other = map[string]string{}
		}
		r.Other[protocol] = answer
	}
}

// Answer is the machine's summary answer for such a protocol, "" if there is
// none.
func (r *PQReadiness) Answer(protocol string) string {
	switch protocol {
	case "TLS":
		return r.TLS
	case "SSH":
		return r.SSH
	case "VPN":
		return r.VPN
	case "Disk":
		return r.DataAtRest
	case "Certificate":
		return r.Certificates
	}
	return r.Other[protocol]
}

// PQPart is one TLS or SSH stack and whether it can use post-quantum key
// exchange.
type PQPart struct {
	Protocol string `json:"protocol"` // "TLS", "SSH", "VPN", "Disk" or "Certificate"
	What     string `json:"what"`     // for example "OpenSSL 3.5.9"
	Path     string `json:"path,omitempty"`
	// OtherNames is how many further names the file at Path has.
	OtherNames  int    `json:"other_names"`
	PostQuantum string `json:"post_quantum"` // ReadyYes, ReadyNo or ReadyUnknown
	Why         string `json:"why"`

	// BySettings says, of a part that is not ready, that its software can
	// use post-quantum key exchange and is set not to. It only lets a
	// service that uses the software name the cause, so it is not saved:
	// reports do not say what it would take to change an answer.
	BySettings bool `json:"-"`

	// Use says whether it was in use during the scan (UseListening,
	// UseRunning, UseLinked, UseNotSeen, or "" if that cannot be told),
	// and UsedBy by which programs (inuse.go).
	Use    string `json:"use,omitempty"`
	UsedBy string `json:"used_by,omitempty"`

	// In is the container or image the file is in, if any.
	In string `json:"in,omitempty"`

	// Kind says what sort of thing the part is (KindProgram, KindSetting,
	// KindService), so a report can list each sort in a table of its own.
	// A library, and any part saved before kinds existed, has none.
	Kind string `json:"kind,omitempty"`
}

// The kinds of part. A library (OpenSSL, GnuTLS, SChannel, libssh) is the
// empty kind, and the SSH parts are listed together whatever their kind.
const (
	// KindProgram is a program that has its own TLS: a Go program.
	KindProgram = "program"
	// KindRuntime is a runtime that programs run on and that has TLS settings
	// of its own: a Java installation, the .NET Framework. Its details are in
	// the report's Platforms section.
	KindRuntime = "runtime"
	// KindSetting is a setting of a service (an nginx directive) that
	// rules post-quantum key exchange out.
	KindSetting = "setting"
	// KindService is a listening service that was connected to, to see
	// what it accepts.
	KindService = "service"
)

// Ready, NotReady, NotReadyBySettings and NotKnown give a part its answer.
// They set the three fields together, so that a part never keeps the reason
// of an answer it no longer gives.

// Ready marks the part as able to use post-quantum key exchange.
func (p *PQPart) Ready(why string) { p.PostQuantum, p.Why, p.BySettings = ReadyYes, why, false }

// NotReady marks the part as unable to.
func (p *PQPart) NotReady(why string) { p.PostQuantum, p.Why, p.BySettings = ReadyNo, why, false }

// NotReadyBySettings marks the part as unable to because of how it is set
// up (or because it has not been restarted since an update).
func (p *PQPart) NotReadyBySettings(why string) {
	p.PostQuantum, p.Why, p.BySettings = ReadyNo, why, true
}

// NotKnown marks the part as one that could not be told either way.
func (p *PQPart) NotKnown(why string) { p.PostQuantum, p.Why, p.BySettings = ReadyUnknown, why, false }

// VersionText is "OpenSSL 3.5.9", or the name alone without a version.
func VersionText(name, version string) string {
	if version == "" {
		return name
	}
	return name + " " + version
}

// BundledMark (used by the libraries' readiness parts, and left off a part inside a container image) goes after the name of a library found by the disk search
// ("NSS 3.125.1 (bundled copy)"): a copy that came with other software,
// such as Firefox's own NSS, not the system's. It is part of the name, not
// of the reason, since it says which copy this is, whatever the answer.
const BundledMark = " (bundled copy)"

// JudgedByFile are the libraries whose post-quantum answer comes from what
// the file holds, so they need no version for it.
var JudgedByFile = map[string]bool{"Mbed TLS": true, "Botan": true, "wolfSSL": true}
