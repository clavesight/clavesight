// Package opensshreport is the part of a machine's report about OpenSSH: the
// servers and clients with their settings, the servers' own keys and
// certificates, and the keys and authorities they trust.
package opensshreport

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// AuthorizedKeys sums up the keys that can log in to an SSH server.
type AuthorizedKeys struct {
	// Files is AuthorizedKeysFile as in force (sshd's default if not
	// set); Command an AuthorizedKeysCommand, which is never run, so the
	// keys it gives are not known.
	Files   string `json:"files"`
	Command string `json:"command,omitempty"`

	// Users counts the users with at least one key, Keys the keys.
	Users int `json:"users"`
	Keys  int `json:"keys"`
	// Kinds counts the keys by kind, users not named.
	Kinds []AuthorizedKeyKind `json:"kinds"`
	// UserKeys is every key that can log in, by user, file and kind (not
	// the certificate authorities). Which of them are poor is the
	// policy's to say (see PoorKeys).
	UserKeys []UserKey `json:"user_keys"`
	// Poor is in results saved by earlier versions, which kept only the
	// keys their policy called poor. It is no longer written; read it
	// through ByUser.
	Poor []UserKey `json:"poor"`
	// Authorities are the lines that trust a certificate authority.
	Authorities []AuthorizedAuthority `json:"authorities"`
	// NotRead counts the users whose files could not be read (most
	// often: not run as root, as home folders are private).
	NotRead int `json:"not_read"`
}

// AuthorizedKeyKind is how many keys there are of one kind.
type AuthorizedKeyKind struct {
	Key       string      `json:"key"` // "RSA 3072 bits", "Ed25519"
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
	Count     int         `json:"count"`
}

// UserKey is one user's keys of one kind in one file.
type UserKey struct {
	User      string      `json:"user"`
	File      string      `json:"file"`
	Lines     []int       `json:"lines"`
	Key       string      `json:"key"`
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}

// ByUser gives the keys by user that the report holds: every one, or in a
// result saved by an earlier version only those that were poor then.
func (a *AuthorizedKeys) ByUser() []UserKey {
	if a.UserKeys != nil {
		return a.UserKeys
	}
	return a.Poor
}

// PoorKeys gives the keys the policy called poor: those of ByUser with a
// verdict under PartPoorAuthorized.
func (a *AuthorizedKeys) PoorKeys(v *judgement.Report) []UserKey {
	poor := []UserKey{}
	for _, k := range a.ByUser() {
		if v.Of(PartPoorAuthorized, k.Key).Classification != "" {
			poor = append(poor, k)
		}
	}
	return poor
}

// AuthorizedAuthority is a "cert-authority" line: the user lets in
// anyone with a certificate this authority signed. Classified as a root.
type AuthorizedAuthority struct {
	User      string      `json:"user"`
	File      string      `json:"file"`
	Line      int         `json:"line"`
	Key       string      `json:"key"`
	Algorithm string      `json:"algorithm"`
	Bits      scalar.Bits `json:"bits"`
	Curve     string      `json:"curve,omitempty"`
}

// Server is one OpenSSH server's key exchange setting.
type Server struct {
	// Software is whose settings these are ("OpenSSH"). Empty in records
	// written before it was added, which are all OpenSSH.
	Software string   `json:"software,omitempty"`
	Path     string   `json:"path"` // its sshd_config
	Files    []string `json:"files"`

	// Program is the sshd program, if found, and Version the OpenSSH
	// version written in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build"`

	// Starts says whether the machine starts the server by itself, or when
	// somebody connects: StartsYes, StartsNo or "" if not known. Ports are the
	// ports its settings name; there are none if they leave it at 22.
	Starts string `json:"starts,omitempty"`
	Ports  []int  `json:"ports"`

	// KexSetting is KexAlgorithms as written ("" if not set: sshd's
	// default), and KexSetIn the file it is in.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// KeyExchange lists the names the setting allows or adds, classified,
	// unless they come from the crypto policy (listed there).
	KeyExchange []settingreport.Algorithm `json:"key_exchange"`

	// HostKeyAlgorithmsSetting is HostKeyAlgorithms as written ("" if not
	// set: sshd's default, every algorithm for its host keys), in
	// HostKeyAlgorithmsSetIn, and HostKeyAlgorithms the names it allows or
	// adds, classified, unless they come from the crypto policy.
	HostKeyAlgorithmsSetting string                    `json:"host_key_algorithms_setting,omitempty"`
	HostKeyAlgorithmsSetIn   string                    `json:"host_key_algorithms_set_in,omitempty"`
	HostKeyAlgorithms        []settingreport.Algorithm `json:"host_key_algorithms"`

	// CiphersSetting and MACsSetting are Ciphers and MACs as written (""
	// if not set: the default applies), in CiphersSetIn and MACsSetIn;
	// Ciphers and MACs are the names they allow or add, classified (a
	// "-" list removes names from the default, so lists none). They do
	// not matter for post-quantum readiness.
	CiphersSetting string                    `json:"ciphers_setting,omitempty"`
	CiphersSetIn   string                    `json:"ciphers_set_in,omitempty"`
	Ciphers        []settingreport.Algorithm `json:"ciphers"`
	MACsSetting    string                    `json:"macs_setting,omitempty"`
	MACsSetIn      string                    `json:"macs_set_in,omitempty"`
	MACs           []settingreport.Algorithm `json:"macs"`

	// PubkeyAuthentication is whether people may log in with keys, as written
	// ("" if not set, which means yes, or if a file could not be read), in
	// PubkeyAuthenticationSetIn. PubkeyAuthenticationForSome says that a Match
	// block allows it for some connections, or may.
	PubkeyAuthentication        string `json:"pubkey_authentication,omitempty"`
	PubkeyAuthenticationSetIn   string `json:"pubkey_authentication_set_in,omitempty"`
	PubkeyAuthenticationForSome bool   `json:"pubkey_authentication_for_some"`

	// AuthenticationMethods is how people must prove who they are, as written, with
	// the same three facts. ForSome says that a Match block has a list that a login
	// key can be part of, or may.
	AuthenticationMethods        string `json:"authentication_methods,omitempty"`
	AuthenticationMethodsSetIn   string `json:"authentication_methods_set_in,omitempty"`
	AuthenticationMethodsForSome bool   `json:"authentication_methods_for_some"`

	// SignatureSettings are the other lists of signature algorithms, and what goes with them.
	SignatureSettings []SignatureSetting `json:"signature_settings"`

	// HostKeys are the server's own keys, from the HostKey lines or, if
	// there are none, sshd's default files.
	HostKeys []HostKey `json:"host_keys"`
	// UserCAKeys are the certificate authority keys named by
	// TrustedUserCAKeys: sshd lets in anyone whose user certificate one of
	// them signed.
	UserCAKeys []AuthorityKey `json:"user_ca_keys"`
	// HostCertificates are the OpenSSH certificates the HostCertificate
	// lines name: a host key signed by a certificate authority's key.
	HostCertificates []HostCertificate `json:"host_certificates"`
	// AuthorizedKeys sums up the users' keys that can log in
	// (authorizedkeys.go): only poor keys are listed by user.
	AuthorizedKeys *AuthorizedKeys `json:"authorized_keys"`
	// HostKeysUnreadable names a file that could not be read, so the list
	// of host keys may be incomplete.
	HostKeysUnreadable string `json:"host_keys_unreadable,omitempty"`

	// Unreadable names a file that could not be read, so the setting is
	// not known.
	Unreadable string `json:"unreadable,omitempty"`
}

// The values of Server.Starts.
const (
	StartsYes = "yes"
	StartsNo  = "no"
)

// LoginKeysRefusedBy names the settings that let nobody log in to the server with a
// key ("`A` and `B`"), "" if there is none or that is not certain. Each is enough by
// itself.
func (s Server) LoginKeysRefusedBy() string {
	settings := []string{}
	if strings.EqualFold(s.PubkeyAuthentication, "no") && !s.PubkeyAuthenticationForSome {
		settings = append(settings, "`PubkeyAuthentication`")
	}
	if s.AuthenticationMethods != "" && !MethodsTakeKeys(s.AuthenticationMethods) && !s.AuthenticationMethodsForSome {
		settings = append(settings, "`AuthenticationMethods`")
	}
	return strings.Join(settings, " and ")
}

// MethodsTakeKeys says whether a value of AuthenticationMethods has a login key in it.
// The value is one or more lists ("publickey,password password"): a person must do
// everything in one of them. A method can have a part after a colon.
func MethodsTakeKeys(value string) bool {
	for _, method := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(" \t,\"", r) }) {
		method, _, _ = strings.Cut(method, ":")
		if strings.EqualFold(method, "publickey") || strings.EqualFold(method, "any") {
			return true
		}
	}
	return false
}

// SignatureSetting is a list of the signature algorithms that OpenSSH accepts, so
// of the kinds of key: PubkeyAcceptedAlgorithms for logging in, or
// CASignatureAlgorithms for a certificate authority's, or a client's
// HostKeyAlgorithms for a server's, or HostbasedAcceptedAlgorithms for a machine that
// logs in with its own key. Two more have no algorithms: HostbasedAuthentication, which
// is there with that list only if it is on, and RequiredRSASize, the fewest bits of an
// RSA key. Those not set are left out.
type SignatureSetting struct {
	Name string `json:"name"`

	// Setting is as written for every connection, and SetIn the file; both are
	// empty if only ForSome is true.
	Setting string `json:"setting,omitempty"`
	SetIn   string `json:"set_in,omitempty"`

	// Algorithms are the names it allows or adds, those of the crypto policy too.
	Algorithms []settingreport.Algorithm `json:"algorithms"`

	// ForSome is true if a Host or Match block sets it for some connections.
	ForSome bool `json:"for_some_connections"`
}

// SignatureItem names an algorithm of such a setting, as judged.
func SignatureItem(setting, algorithm string) string { return setting + " " + algorithm }

// Client is one OpenSSH client (the ssh program) and its key exchange
// setting.
type Client struct {
	// Software is as Server.Software.
	Software string   `json:"software,omitempty"`
	Path     string   `json:"path"` // its ssh_config
	Files    []string `json:"files"`

	// Program is the ssh program, and Version the OpenSSH version written
	// in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build"`

	// KexSetting is KexAlgorithms as written, for every connection ("" if
	// not set: the client's default), and KexSetIn the file it is in.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// KeyExchange lists the names the setting allows or adds, classified,
	// unless they come from the crypto policy (listed there).
	KeyExchange []settingreport.Algorithm `json:"key_exchange"`

	// CiphersSetting and MACsSetting are Ciphers and MACs as written (""
	// if not set: the default applies), in CiphersSetIn and MACsSetIn;
	// Ciphers and MACs are the names they allow or add, classified (a
	// "-" list removes names from the default, so lists none). They do
	// not matter for post-quantum readiness.
	CiphersSetting string                    `json:"ciphers_setting,omitempty"`
	CiphersSetIn   string                    `json:"ciphers_set_in,omitempty"`
	Ciphers        []settingreport.Algorithm `json:"ciphers"`
	MACsSetting    string                    `json:"macs_setting,omitempty"`
	MACsSetIn      string                    `json:"macs_set_in,omitempty"`
	MACs           []settingreport.Algorithm `json:"macs"`

	// SignatureSettings are the lists of signature algorithms, and what goes with them.
	SignatureSettings []SignatureSetting `json:"signature_settings"`

	// HostAuthorities are the "@cert-authority" lines of the machine's
	// known hosts file: keys of authorities whose host certificates the
	// client accepts, for the hosts each names.
	HostAuthorities []AuthorityKey `json:"host_authorities"`

	// Overrides are KexAlgorithms settings in blocks of ssh_config for
	// particular hosts or conditions ("Host *.example.com"). They do not
	// change the answer for the machine, but they can for the connections
	// they name.
	Overrides []ClientOverride `json:"overrides"`

	// UserIncludes are Include lines that name a user's own files
	// ("~/.ssh/config.d/*"), which are not read.
	UserIncludes []string `json:"user_includes"`

	// Unreadable names a file that could not be read, so the setting is
	// not known.
	Unreadable string `json:"unreadable,omitempty"`
}

// ClientOverride is one KexAlgorithms setting that applies to some
// connections only.
type ClientOverride struct {
	File string `json:"file"`
	// Condition is the Host or Match line it is under.
	Condition string `json:"condition,omitempty"`
	Value     string `json:"value"`
}

// AuthorityKey is a certificate authority's key that a server or client
// trusts to sign certificates: a user CA of sshd (TrustedUserCAKeys) or a
// "@cert-authority" line of known hosts. It is trusted directly, as a root,
// so it is classified as one.
type AuthorityKey struct {
	// File is the file it is in.
	File string `json:"file"`
	// Hosts is the host pattern of a "@cert-authority" line ("*.example.com").
	Hosts string `json:"hosts,omitempty"`
	// Note says why a file could not be described.
	Note string `json:"note,omitempty"`

	Type              string                  `json:"type,omitempty"`
	Kind              string                  `json:"kind,omitempty"`
	Bits              scalar.Bits             `json:"bits"`
	Curve             string                  `json:"curve,omitempty"`
	SHA256Fingerprint string                  `json:"sha256_fingerprint,omitempty"`
	Comment           string                  `json:"comment,omitempty"`
	Algorithm         settingreport.Algorithm `json:"algorithm"`
}

// HostCertificate is one OpenSSH host certificate: the host key it is
// for, and the certificate authority's key that signed it. Clients that trust
// the authority accept the host on the strength of that key, so it is
// classified as a root key.
type HostCertificate struct {
	// Path is the certificate file the configuration names.
	Path string `json:"path"`
	// Note says why the file could not be described.
	Note string `json:"note,omitempty"`

	// Type is the certificate's own type ("ssh-ed25519-cert-v01@openssh.com").
	Type string `json:"type,omitempty"`
	// Key is the host key inside the certificate, classified as an
	// end-entity key.
	Key settingreport.Algorithm `json:"key"`
	// KeyKind, Bits and Curve describe it.
	KeyKind string      `json:"key_kind,omitempty"`
	Bits    scalar.Bits `json:"bits"`
	Curve   string      `json:"curve,omitempty"`

	KeyID       string   `json:"key_id,omitempty"`
	Serial      uint64   `json:"serial"`
	Principals  []string `json:"principals"`
	ValidAfter  string   `json:"valid_after,omitempty"`
	ValidBefore string   `json:"valid_before,omitempty"`
	// Expired says the certificate's end date has passed.
	Expired bool `json:"expired"`

	// Authority is the certificate authority's key that signed it.
	Authority settingreport.Algorithm `json:"authority"`
	// AuthorityKind, AuthorityBits, AuthorityCurve and AuthoritySHA256
	// describe it.
	AuthorityKind   string      `json:"authority_kind,omitempty"`
	AuthorityBits   scalar.Bits `json:"authority_bits"`
	AuthorityCurve  string      `json:"authority_curve,omitempty"`
	AuthoritySHA256 string      `json:"authority_sha256_fingerprint,omitempty"`
}

// HostKey is one host key of an OpenSSH server. Its public half is read
// (the .pub file next to the private key), so it needs no special rights.
type HostKey struct {
	// Path is the private key file the configuration names; the public
	// key is read from Path + ".pub".
	Path string `json:"path"`

	// Type is the SSH key type ("ssh-ed25519"), Kind its family ("RSA",
	// "ECDSA", "Ed25519"), with Bits and Curve where they apply.
	Type  string      `json:"type,omitempty"`
	Kind  string      `json:"kind,omitempty"`
	Bits  scalar.Bits `json:"bits"`
	Curve string      `json:"curve,omitempty"`

	// SHA256Fingerprint is in the form "ssh-keygen -l" shows.
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`

	// Algorithm is the key type as the network scan names and classifies
	// it, so a key here and one offered by a server compare directly.
	Algorithm settingreport.Algorithm `json:"algorithm"`

	// NotOffered: HostKeyAlgorithms lists no algorithm that uses this key,
	// so sshd does not present it (a FIPS system's sshd leaves out Ed25519,
	// for example) even though the file is there.
	NotOffered bool `json:"not_offered"`

	// Note says why the key could not be described (no .pub file).
	Note string `json:"note,omitempty"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	// What sshd_config and ssh_config allow; the item is the algorithm's
	// name.
	PartSSHDKex             = "sshd_kex"
	PartSSHDHostAlgo        = "sshd_host_key_algorithm"
	PartSSHDCipher          = "sshd_cipher"
	PartSSHDMAC             = "sshd_mac"
	PartSSHClientKex        = "ssh_client_kex"
	PartSSHCipher           = "ssh_client_cipher"
	PartSSHMAC              = "ssh_client_mac"
	PartSSHSignature        = "ssh_signature_algorithm"        // SignatureItem
	PartSSHDHostKey         = "sshd_host_key"                  // HostKey.Path
	PartOpenSSHServer       = "openssh_server"                 // Server.Path
	PartOpenSSHClient       = "openssh_client"                 // Client.Path
	PartOpenSSHInContainers = "openssh_in_containers"          // ContainersItem
	PartHostCertKey         = "ssh_host_certificate_key"       // HostCertificate.Path
	PartHostCertAuthority   = "ssh_host_certificate_authority" // HostCertificate.Path
	PartUserCA              = "ssh_user_ca"                    // AuthorityItem
	PartHostCA              = "ssh_host_ca"                    // AuthorityItem
	PartAuthorizedKind      = "authorized_key_kind"            // AuthorizedKeyKind.Key
	PartPoorAuthorized      = "poor_authorized_key"            // UserKey.Key, poor keys only
	PartAuthorizedAuthority = "authorized_authority_key"       // AuthorizedAuthority.Key
)

// ServerItem names an OpenSSH server in the findings, by its
// sshd_config.
func ServerItem(s Server) string {
	return softwarereport.VersionText("OpenSSH server", s.Version) + " (" + s.Path + ")"
}

// ClientItem names an OpenSSH client in the findings, by its
// ssh_config.
func ClientItem(c Client) string {
	return softwarereport.VersionText("OpenSSH client", c.Version) + " (" + c.Path + ")"
}

// ContainersItem names an OpenSSH program of images or a container in the findings.
func ContainersItem(p InContainers) string {
	name := "OpenSSH client"
	if p.Server {
		name = "OpenSSH server"
	}
	where := p.Path
	if p.Container != "" {
		where += " in " + p.Container
	}
	return softwarereport.VersionText(name, p.Version) + " (" + where + ")"
}

// AuthorityItem is a trusted certificate authority key, as judged: the file
// that trusts it and what the key is.
func AuthorityItem(file, key string) string { return file + ": " + key }

// InContainers is an OpenSSH program in images or a container, and what is set there
// for its key exchange, ciphers and MACs. Unlike the machine's own, only that is read.
type InContainers struct {
	// Path is the program: its place on the machine for one in images, and in the
	// container for one that Container names.
	Path string `json:"path"`

	// Server is true for sshd, and false for ssh.
	Server  bool   `json:"server"`
	Version string `json:"version"`

	// Container names the container whose settings are not its image's: they were
	// changed there, or something is mounted over them. It is empty for images.
	Container string `json:"container,omitempty"`

	// Settings has one for each image that holds the program, as images that share it
	// can set it up differently, and a single one for a container.
	Settings []ContainerSetting `json:"settings"`
}

// ContainerSetting is what OpenSSH is set to use in one image or container.
type ContainerSetting struct {
	// Layers are the image's folders, the bottom one first; none for a container.
	Layers []string `json:"layers"`

	// KexSetting is KexAlgorithms as written ("" if not set: the default), and
	// KexSetIn the file it is in, as the container sees it.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// CiphersSetting and MACsSetting are Ciphers and MACs in the same way. A report
	// saved by an earlier version has neither, and nothing is said of them then.
	CiphersSetting string `json:"ciphers_setting,omitempty"`
	CiphersSetIn   string `json:"ciphers_set_in,omitempty"`
	MACsSetting    string `json:"macs_setting,omitempty"`
	MACsSetIn      string `json:"macs_set_in,omitempty"`

	// NotRead says why the settings are not known.
	NotRead string `json:"not_read,omitempty"`
}

// ListedNames lists the names in a setting such as Ciphers, leaving out a leading "+" or
// "^" (names added to the default, or put first). A "-" setting removes names from the
// default, so it lists none. primitives gives what an algorithm is made of. Unlike the
// key exchange names, those from the crypto policy are listed here too, as the crypto
// policy section does not show such settings.
func ListedNames(setting string, primitives func(string) []string) []settingreport.Algorithm {
	names := []settingreport.Algorithm{}
	if strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, settingreport.Algorithm{Name: name, Primitives: append([]string{}, primitives(name)...)})
		}
	}
	return names
}
