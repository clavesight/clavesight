package hostreport

import (
	"slices"
	"strings"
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
// report and the readiness report made with -from): "ready", "partly",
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

	// Fixes says what it takes to make the TLS, SSH and VPN answers "yes":
	// the kinds (FixSettings, FixSoftware, FixUnknown) among the parts that
	// count and are not ready. Empty if none of them is not ready.
	Fixes []string `json:"fixes"`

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

	// Fix says what it takes to make a part that is not ready ready:
	// FixSettings or FixSoftware; "" if that cannot be told, or the part
	// is ready.
	Fix string `json:"fix,omitempty"`

	// Use says whether it was in use during the scan (UseListening,
	// UseRunning, UseLinked, UseNotSeen, or "" if that cannot be told),
	// and UsedBy by which programs (inuse.go).
	Use    string `json:"use,omitempty"`
	UsedBy string `json:"used_by,omitempty"`

	// In is the container or image the file is in, if any.
	In string `json:"in,omitempty"`
}

// Ready, NotReady and NotKnown give a part its answer. They set the three
// fields together, so that a part never keeps the fix or the reason of an
// answer it no longer gives.

// Ready marks the part as able to use post-quantum key exchange.
func (p *PQPart) Ready(why string) { p.PostQuantum, p.Why, p.Fix = ReadyYes, why, "" }

// NotReady marks the part as unable to. fix is what it would take
// (FixSettings or FixSoftware), or "" if that cannot be told or nothing
// should be changed, as when FIPS mode is what rules it out.
func (p *PQPart) NotReady(why, fix string) { p.PostQuantum, p.Why, p.Fix = ReadyNo, why, fix }

// NotKnown marks the part as one that could not be told either way.
func (p *PQPart) NotKnown(why string) { p.PostQuantum, p.Why, p.Fix = ReadyUnknown, why, "" }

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

// The kinds of change that make a part that is not ready ready (PQPart.Fix
// and PQReadiness.Fixes).
const (
	// FixSettings: the software can do it, and is set not to (or needs a
	// restart to use what is installed).
	FixSettings = "settings"
	// FixSoftware: it needs a newer or different version of the software.
	FixSoftware = "software"
	// FixUnknown is used in PQReadiness.Fixes only, for a part whose Fix is "".
	FixUnknown = "unknown"
)

// FixText says what the kinds in PQReadiness.Fixes mean; "" for none.
func FixText(fixes []string) string {
	has := func(kind string) bool { return slices.Contains(fixes, kind) }
	known := ""
	switch {
	case has(FixSettings) && has(FixSoftware):
		known = "settings changes and newer software"
	case has(FixSettings):
		known = "settings changes only"
	case has(FixSoftware):
		known = "newer software"
	}
	switch {
	case !has(FixUnknown):
		return known
	case known == "":
		return "cannot be told"
	}
	return strings.TrimSuffix(known, " only") + ", and more that cannot be told"
}

// FixKinds lists, sorted, the kinds of change the parts that are not ready
// need, for PQReadiness.Fixes.
func FixKinds(parts []PQPart) []string {
	kinds := []string{}
	for _, part := range parts {
		if part.PostQuantum != ReadyNo {
			continue
		}
		kind := part.Fix
		if kind == "" {
			kind = FixUnknown
		}
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	return kinds
}
