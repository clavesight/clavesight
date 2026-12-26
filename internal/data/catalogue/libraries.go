package catalogue

import (
	"slices"

	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// Evidence is what a scan saw of a library, a program with cryptography of
// its own, or a service: all that Abilities goes by.
type Evidence struct {
	// Name is the product's name as the reports have it, and Version its own
	// version, "" if not known.
	Name, Version string

	// LookedFor are the algorithms whose names were looked for in the file
	// (InFile says which are worth it), and FoundInFile those that were
	// there. An algorithm that was not looked for is not known either way.
	LookedFor, FoundInFile []string

	// BuiltWith is what the file says it was built with, or by: a
	// cryptography library with its version ("ring 0.17.8"), or a vendor's
	// own build (OpenSSHForWindows).
	BuiltWith []string
}

// Abilities is what a product can do.
type Abilities struct {
	// Capabilities are for people to read: "TLS 1.3", "ML-KEM".
	Capabilities []string
	// Primitives are what the policy classifies: "OpenSSL-3.5-or-later".
	// Empty when nothing can be said, or there is nothing to judge.
	Primitives []string
}

// Can says whether a capability is among them.
func (a Abilities) Can(capability string) bool { return slices.Contains(a.Capabilities, capability) }

// The capabilities that are not algorithms.
const (
	TLS13          = "TLS 1.3"
	Providers      = "providers"
	MLKEMByDefault = "ML-KEM on by default"
)

// product is one row of the table: what a product can do, and from when.
type product struct {
	// can are its capabilities.
	can []ability

	// from are its primitives by version, the newest first: the first whose
	// version the product has reached is the one it gets.
	from []release

	// with and without are the primitives of a product whose file tells
	// whether it has post-quantum cryptography. They come before from.
	with, without string

	// byFile is set when the file alone gives the answer, so that the
	// version need not be known.
	byFile bool
}

// ability is one capability.
type ability struct {
	name  string
	since []int // the first version with it; nil for every version
	// inFile is set for one that depends on how the product was built, so
	// the name has to be in the file as well.
	inFile bool
}

// release is the primitive for the versions from one on.
type release struct {
	since     []int // nil for every version
	primitive string
}

// sshClient is the row of the SSH clients that bring their own cryptography.
// They hold the names of the key exchanges they can do. Checked with PuTTY
// 0.76, 0.78, 0.83 and 0.85 and WinSCP 6.3.7 (December 2026): 0.76 has no
// post-quantum key exchange, 0.78 has sntrup761, 0.83 adds ML-KEM.
var sshClient = product{byFile: true, with: SSHClientPQ, without: SSHClientNoPQ,
	can: []ability{{name: MLKEM, inFile: true}, {name: SNTRUP761, inFile: true}}}

// sshServer is the row of an SSH server like them, Dropbear.
var sshServer = product{byFile: true, with: SSHServerPQ, without: SSHServerNoPQ, can: sshClient.can}

// products is the table. rustls and OpenSSH, whose answer depends on what
// they were built with, have rules of their own (Of).
//
// Nettle has a capability but no primitive: no Nettle release has ML-KEM or
// ML-DSA (4.0 added only SLH-DSA), and GnuTLS, its main user, gets its
// post-quantum algorithms from leancrypto instead, so judging Nettle would
// flag every Linux machine without saying anything useful.
var products = map[string]product{
	// OpenSSL 3.5 (April 2025) added ML-KEM, ML-DSA and SLH-DSA.
	"OpenSSL": {
		can: []ability{{name: TLS13, since: []int{1, 1, 1}}, {name: Providers, since: []int{3}},
			{name: MLKEM, since: []int{3, 5}}, {name: MLDSA, since: []int{3, 5}}, {name: SLHDSA, since: []int{3, 5}}},
		from: []release{{[]int{3, 5}, "OpenSSL-3.5-or-later"}, {[]int{2}, "OpenSSL-3.0-to-3.4"},
			{[]int{1, 1}, "OpenSSL-1.1"}, {nil, "OpenSSL-1.0-or-older"}}},

	// LibreSSL had ML-KEM inside from 4.1 and as an API from 4.2, but
	// offers it in TLS (the hybrid key share MLKEM768_X25519, which is
	// X25519MLKEM768) only from 4.3.0 (release notes). TLS 1.3 came with
	// 3.2, older than any still met. Windows Server 2025 ships LibreSSL
	// 3.8.2 as System32\libcrypto.dll.
	"LibreSSL": {
		can:  []ability{{name: TLS13}, {name: MLKEM, since: []int{4, 3}}},
		from: []release{{[]int{4, 3}, "LibreSSL-4.3-or-later"}, {nil, "LibreSSL-4.2-or-older"}}},

	// GnuTLS turned TLS 1.3 on in 3.6.5, and added the hybrid ML-KEM
	// groups (X25519MLKEM768, SecP256r1MLKEM768) in 3.8.8. ML-KEM is only
	// there when GnuTLS was built with leancrypto or liboqs: Red Hat's
	// 3.8.10 (RHEL 9 and 10) is, Debian 13's 3.8.9 is not. The primitive of
	// a 3.8.8 or later goes by the file (Of).
	"GnuTLS": {
		can: []ability{{name: TLS13, since: []int{3, 6, 5}}, {name: MLKEM, since: []int{3, 8, 8}, inFile: true}},
		from: []release{{[]int{3, 8, 8}, ""}, {[]int{3, 6, 5}, "GnuTLS-3.6.5-to-3.8.7"},
			{nil, "GnuTLS-3.6.4-or-older"}},
		with: "GnuTLS-with-ML-KEM", without: gnuTLSBuiltWithout},

	// NSS added the hybrid group mlkem768x25519 to TLS in 3.105
	// (September 2024), and made it a default group in 3.118.
	"NSS": {
		can:  []ability{{name: MLKEM, since: []int{3, 105}}, {name: MLKEMByDefault, since: []int{3, 118}}},
		from: []release{{[]int{3, 105}, "NSS-3.105-or-later"}, {nil, "NSS-3.104-or-older"}}},

	// Libgcrypt added ML-KEM in 1.11.0 (June 2024) and ML-DSA in 1.12.0
	// (January 2026). libssh can use it instead of OpenSSL.
	"Libgcrypt": {
		can:  []ability{{name: MLKEM, since: []int{1, 11}}, {name: MLDSA, since: []int{1, 12}}},
		from: []release{{[]int{1, 11}, "Libgcrypt-1.11-or-later"}, {nil, "Libgcrypt-1.10-or-older"}}},

	// libssh added its post-quantum key exchanges (mlkem768x25519-sha256,
	// mlkem768nistp256-sha256, sntrup761x25519-sha512) in 0.12.0.
	"libssh": {
		can:  []ability{{name: MLKEM, since: []int{0, 12}}, {name: SNTRUP761, since: []int{0, 12}}},
		from: []release{{[]int{0, 12}, "libssh-0.12-or-later"}, {nil, "libssh-0.11-or-older"}}},

	"Nettle": {can: []ability{{name: SLHDSA, since: []int{4}}}},

	// Mbed TLS has no post-quantum algorithm in any release checked (3.6.6;
	// ML-DSA and ML-KEM are on its roadmap), so its files are asked for the
	// standard algorithms' names, which a release that has them would hold.
	"Mbed TLS": {byFile: true, with: "MbedTLS-with-post-quantum", without: "MbedTLS-without-post-quantum",
		can: []ability{{name: MLKEM, inFile: true}, {name: MLDSA, inFile: true}}},

	// Botan 3.x has ML-KEM in TLS as the group x25519/ML-KEM-768.
	"Botan": {byFile: true, with: "Botan-with-ML-KEM", without: "Botan-without-ML-KEM",
		can: []ability{{name: TLS13}, {name: MLKEM, inFile: true}}},

	// wolfSSL has ML-KEM only if it was built with it.
	"wolfSSL": {byFile: true, with: "wolfSSL-with-ML-KEM", without: "wolfSSL-without-ML-KEM",
		can: []ability{{name: MLKEM, inFile: true}}},

	// AWS-LC has ML-KEM in TLS from 1.36.0, and in its FIPS branch 3.
	"AWS-LC": {byFile: true, with: "AWS-LC-with-ML-KEM", without: "AWS-LC-without-ML-KEM",
		can: []ability{{name: TLS13}, {name: MLKEM, inFile: true}}},

	// BoringSSL has no version.
	"BoringSSL": {byFile: true, with: "BoringSSL-with-ML-KEM", without: "BoringSSL-without-ML-KEM",
		can: []ability{{name: MLKEM, inFile: true}}},

	// Erlang's TLS has had TLS 1.3 on since ssl 10.0 (Erlang 23) and
	// X25519MLKEM768 since 11.5 (Erlang 28.3), and its SSH has had
	// mlkem768x25519-sha256 since ssh 5.5 (Erlang 28.4): their release notes,
	// and asked of ten releases. Both need an Erlang built with OpenSSL 3.5.
	//
	// The SSH has no primitive: it comes with every Erlang and few programs
	// use it, so judging it would flag every RabbitMQ for nothing.
	ErlangTLS: {
		can:  []ability{{name: TLS13, since: []int{10}}, {name: MLKEM, since: []int{11, 5}, inFile: true}},
		from: []release{{[]int{11, 5}, ""}, {nil, erlangWithout}},
		with: erlangWith, without: erlangWithout},
	ErlangSSH: {can: []ability{{name: MLKEM, since: []int{5, 5}, inFile: true}}},

	// The provider that gives OpenSSL 3 liboqs's algorithms.
	OQSProvider: {byFile: true, can: []ability{{name: MLKEM}, {name: MLDSA}}},

	"PuTTY": sshClient, "TortoisePlink": sshClient, "WinSCP": sshClient, "KiTTY": sshClient,
	"FileZilla": sshClient, "FileZilla's libfzssh": sshClient, "MobaXterm": sshClient,
	Dropbear: sshServer, DropbearClient: sshClient,

	// The IPsec software. Its settings are judged by the VPN subject.
	"strongSwan": {can: []ability{{name: MLKEM, since: []int{6, 0}}}},
	// Tailscale's own documentation, read 2026-12-26: between two devices of 1.106 or later.
	"Tailscale": {can: []ability{{name: MLKEM, since: []int{1, 106}}}},
	// NetBird's: experimental, and off unless switched on.
	"NetBird":   {can: []ability{{name: MLKEM, since: []int{0, 85}}}},
	"Libreswan": {can: []ability{{name: MLKEM, since: []int{5, 4}}}},
}

// Names that other packages use too.
const (
	// OQSProvider is the Open Quantum Safe provider for OpenSSL 3.
	OQSProvider = "Open Quantum Safe provider (oqsprovider)"

	// Rustls is the TLS library of programs written in Rust, and what it can
	// be built with. rustls does its cryptography with a "provider": aws-lc-rs
	// has ML-KEM, which rustls offers in TLS from 0.23.22, or before that with
	// the crate rustls-post-quantum; ring has none.
	Rustls            = "rustls"
	AWSLC             = "aws-lc-rs"
	Ring              = "ring"
	RustlsPostQuantum = "rustls-post-quantum"

	// ErlangTLS and ErlangSSH are the libraries "ssl" and "ssh" of Erlang/OTP.
	ErlangTLS = "Erlang TLS"
	ErlangSSH = "Erlang SSH"

	erlangWith    = "Erlang-TLS-with-ML-KEM"
	erlangLater   = "Erlang-TLS-ML-KEM-after-classical"
	erlangWithout = "Erlang-TLS-without-ML-KEM"

	gnuTLSBuiltWithout = "GnuTLS-without-ML-KEM"
	rustlsWith         = "rustls-with-ML-KEM"
	rustlsWithout      = "rustls-without-ML-KEM"
)

// Of gives what a product can do, going by what was seen of it. A product
// that is not in the table, or whose version is needed and not known, has no
// abilities: nothing is said about it.
func Of(seen Evidence) Abilities {
	switch seen.Name {
	case Rustls:
		return rustls(seen)
	case OpenSSH:
		return openSSHClient(seen)
	case ErlangTLS:
		return erlangTLS(seen)
	}
	if IsSSHLibrary(seen.Name) {
		return sshLibrary(seen)
	}
	return byTable(seen)
}

// byTable is Of for a product of the table that has no rule of its own.
func byTable(seen Evidence) Abilities {
	result := Abilities{Capabilities: []string{}, Primitives: []string{}}
	p := products[seen.Name]
	if !p.byFile && !vercmp.Readable(seen.Version) {
		return result
	}
	reached := func(since []int) bool { return since == nil || vercmp.AtLeast(seen.Version, since...) }

	looked, has := false, false // whether the file was asked, and has something post-quantum
	for _, a := range p.can {
		if !reached(a.since) {
			continue
		}
		if a.inFile {
			looked = looked || slices.Contains(seen.LookedFor, a.name)
			if !slices.Contains(seen.FoundInFile, a.name) {
				continue
			}
			has = true
		}
		result.Capabilities = append(result.Capabilities, a.name)
	}

	primitive := ""
	switch {
	case has:
		primitive = p.with
	case looked:
		primitive = p.without
	default:
		if i := slices.IndexFunc(p.from, func(r release) bool { return reached(r.since) }); i >= 0 {
			primitive = p.from[i].primitive
		}
	}
	if primitive != "" {
		result.Primitives = append(result.Primitives, primitive)
	}
	return result
}

// erlangTLS gives what Erlang's TLS can do. Before ssl 11.7 (Erlang 29) its list
// has the classical groups first. As a server it goes by its own list, so a
// browser that offers both gets a classical one.
func erlangTLS(seen Evidence) Abilities {
	can := byTable(seen)
	if can.Can(MLKEM) && !vercmp.AtLeast(seen.Version, 11, 7) {
		can.Primitives = []string{erlangLater}
	}
	return can
}

// PrefersClassical says whether a product has ML-KEM but puts classical key
// exchange first.
func (a Abilities) PrefersClassical() bool { return slices.Contains(a.Primitives, erlangLater) }

// rustls gives what a copy of rustls can do. With both providers, or neither
// seen, it cannot be told, and no primitive is given.
func rustls(seen Evidence) Abilities {
	_, aws := Built(seen.BuiltWith, AWSLC)
	_, ring := Built(seen.BuiltWith, Ring)
	_, extra := Built(seen.BuiltWith, RustlsPostQuantum)
	switch {
	case aws == ring:
		return Abilities{Capabilities: []string{}, Primitives: []string{}}
	case aws && (extra || vercmp.AtLeast(seen.Version, 0, 23, 22)):
		return Abilities{Capabilities: []string{MLKEM}, Primitives: []string{rustlsWith}}
	}
	return Abilities{Capabilities: []string{}, Primitives: []string{rustlsWithout}}
}

// Built looks a component up in a BuiltWith list, and gives its version ("" if
// the entry has none).
func Built(with []string, name string) (version string, found bool) {
	for _, entry := range with {
		if entry == name {
			return "", true
		}
		if len(entry) > len(name) && entry[:len(name)] == name && entry[len(name)] == ' ' {
			return entry[len(name)+1:], true
		}
	}
	return "", false
}

// InFile lists the algorithms whose names a scan should look for in a
// product's file, as only the file can tell whether it has them. It is empty
// for a product whose version tells.
func InFile(name string) []string {
	names := []string{}
	for _, a := range products[name].can {
		if a.inFile {
			names = append(names, a.name)
		}
	}
	return names
}

// ByFile says whether a product's post-quantum answer comes from what its
// file holds, so that it needs no version for it.
func ByFile(name string) bool { return products[name].byFile }

// Undecided says whether the evidence leaves open if a product has an
// algorithm: its version could have it, only its file tells, and the file was
// not asked (it could not be read, for example). Of then does not list the
// algorithm, which must not be taken for a "no".
func (e Evidence) Undecided(algorithm string) bool {
	for _, a := range products[e.Name].can {
		if a.name == algorithm && a.inFile {
			return (a.since == nil || vercmp.AtLeast(e.Version, a.since...)) && !slices.Contains(e.LookedFor, algorithm)
		}
	}
	return false
}

// Since gives the first version of a product with a capability, as it is
// written ("3.5"); "" if there is none, or every version has it.
func Since(name, capability string) string {
	for _, a := range products[name].can {
		if a.name == capability {
			return written(a.since)
		}
	}
	return ""
}

// BuiltWithout says whether a product's version could have ML-KEM and this
// copy was built without it.
func (a Abilities) BuiltWithout() bool { return slices.Contains(a.Primitives, gnuTLSBuiltWithout) }

// AllPrimitives lists every primitive the catalogue can give. The policy's
// tests use it to check that the built-in policy covers them all.
func AllPrimitives() []string {
	all := []string{rustlsWith, rustlsWithout, erlangLater}
	for _, p := range products {
		all = append(all, p.with, p.without)
		for _, r := range p.from {
			all = append(all, r.primitive)
		}
	}
	all = append(all, javaPrimitives()...)
	all = append(all, goPrimitives()...)
	all = append(all, SSHServerPQ, SSHServerNoPQ)
	slices.Sort(all)
	return slices.DeleteFunc(slices.Compact(all), func(primitive string) bool { return primitive == "" })
}
