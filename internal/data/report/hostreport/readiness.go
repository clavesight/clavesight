package hostreport

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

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

// PQReadiness is the summary. Each topic is answered separately: a machine can
// be ready for TLS and not for SSH.
type PQReadiness struct {
	Answers Answers  `json:"answers"`
	Parts   []PQPart `json:"parts"`

	// Images judges each container image on its own (containers.go).
	Images []ImageReadiness `json:"images"`
}

// Answer is the machine's answer for a topic, "" if there is none.
func (r *PQReadiness) Answer(id string) string { return r.Answers.Of(id) }

// PQPart is one TLS or SSH stack and whether it can use post-quantum key
// exchange.
type PQPart struct {
	// Protocol is the id of the answer the part counts towards: AnswerTLS and
	// the others.
	Protocol string `json:"answer_id"`

	// Name and Version are the software the part is ("OpenSSL", "3.5.9"),
	// for code and programs to go by. Name is a fixed word for each kind of
	// software; both are "" for a part that is no software (a certificate).
	Name    string `json:"name"`
	Version string `json:"version"`

	// Item says which entry of the report the part is, where its path does
	// not: a certificate's SHA-256 fingerprint, the name of a VPN connection
	// or tunnel, or a service setting's place and name.
	Item string `json:"item,omitempty"`

	// What describes the part for people, and may say more than the name:
	// "Go program restic (go1.26.4)". Nothing should be worked out from it.
	What string `json:"what"`

	// Bundled says that this copy of a library came with other software,
	// such as Firefox's own NSS, and is not the system's (see Title).
	Bundled bool `json:"bundled"`

	Path string `json:"path,omitempty"`
	// OtherNames is how many further names the file at Path has.
	OtherNames  int    `json:"other_names"`
	PostQuantum string `json:"post_quantum"` // ReadyYes, ReadyNo or ReadyUnknown
	Why         string `json:"why"`

	// BySettings says, of a part that is not ready, that its software can
	// use post-quantum key exchange and is set not to. It only lets a
	// service that uses the software name the cause, so it is not saved:
	// reports do not say what it would take to change an answer.
	BySettings bool `json:"-"`

	// RestsOn are the post-quantum algorithms that the answer depends on
	// ("ML-KEM-768"), for the policy file's say in it (ApplyTrust). A part
	// that leaves it empty rests on what its protocol offers by default.
	RestsOn []string `json:"-"`
	// NotTrusted says that the part would be ready if the policy file trusted
	// what it rests on.
	NotTrusted bool `json:"-"`

	// InImages are the part's answers in single images, where they differ: one
	// library can be in several, and the crypto policy of one can rule out what
	// another's allows. The images' own answers use them.
	InImages []AnswerInImage `json:"-"`

	// Use says whether it was in use during the scan (UseListening,
	// UseRunning, UseLinked, UseNotSeen, UseSetToStart, UseSwitchedOff, or "" if that cannot be told).
	Use string `json:"use,omitempty"`

	// Programs are all the programs that use it, and Ports and UDPPorts what
	// they listen on; ProgramPorts says which program listens on which, if
	// the scan could tell. UsedBy says it for people.
	Programs     []string       `json:"programs"`
	Ports        []int          `json:"ports"`
	UDPPorts     []int          `json:"udp_ports"`
	ProgramPorts []ProgramPorts `json:"program_ports"`

	// In is the container or image the file is in, if any. An image that has the file and
	// does not use it is left out, unless none does.
	In string `json:"in,omitempty"`

	// Kind says what sort of thing the part is (KindProgram, KindSetting,
	// KindService), so a report can list each sort in a table of its own.
	// A library, and any part saved before kinds existed, has none.
	Kind string `json:"kind,omitempty"`
}

// AnswerInImage is what a part's answer is in one image. Image is its name, "" where every
// image with these layers has the answer.
type AnswerInImage struct {
	Image            string
	Layers           []string
	PostQuantum, Why string
	RestsOn          []string // as PQPart's
}

// The kinds of part. A library (OpenSSL, GnuTLS, SChannel, libssh) is the
// empty kind.
const (
	// KindProgram is a program that has its own TLS or SSH: a Go program, an
	// OpenSSH server or client.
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

// defaultKeyExchange is what a protocol's software offers unless the part
// says otherwise. A protocol that is not here must say so itself: its answer
// may rest on no post-quantum algorithm at all (WireGuard's pre-shared keys,
// a disk's cipher).
var defaultKeyExchange = map[string][]string{
	AnswerTLS: catalogue.TLSDefault,
	AnswerSSH: catalogue.SSHDefault,
}

// ApplyTrust gives the policy file its say: a part that rests only on
// algorithms the file does not trust is not ready, whatever its software can
// do. One whose answer is not known is not ready either, as the best it could
// be is not trusted. A part that is not ready already stays as it is.
func (p *PQPart) ApplyTrust(trust judgement.Trust) {
	for i := range p.InImages {
		a := &p.InImages[i]
		one := PQPart{Protocol: p.Protocol, PostQuantum: a.PostQuantum, Why: a.Why, RestsOn: a.RestsOn}
		one.ApplyTrust(trust)
		a.PostQuantum, a.Why = one.PostQuantum, one.Why
	}
	if !trust.Stricter() || p.PostQuantum == ReadyNo {
		return
	}
	if len(p.RestsOn) == 0 {
		p.RestsOn = defaultKeyExchange[p.Protocol]
	}
	names := []string{}
	for _, primitive := range p.RestsOn {
		if _, refused := trust.Refusal([]string{primitive}); refused && !slices.Contains(names, primitive) {
			names = append(names, primitive)
		}
	}
	if len(names) == 0 {
		return
	}
	why := p.Why + "; but " + judgement.NotTrusted(names)
	if trust.HasKEM(p.RestsOn) {
		p.Why = why // the rest is enough for the answer it has
		return
	}
	p.NotReady(why)
	p.NotTrusted = true
}

// bundledMark goes after the name of a library that came with other software
// ("NSS 3.125.1 (bundled copy)"). It is part of the name, not of the reason,
// since it says which copy this is, whatever the answer.
const bundledMark = " (bundled copy)"

// Title is the part as the readable reports name it.
func (p PQPart) Title() string {
	if p.Bundled {
		return p.What + bundledMark
	}
	return p.What
}

// SoftwarePart starts a part for a piece of software, described by its name
// and version.
func SoftwarePart(answer, name, version string) PQPart {
	return PQPart{Protocol: answer, Name: name, Version: version, What: softwarereport.VersionText(name, version)}
}
