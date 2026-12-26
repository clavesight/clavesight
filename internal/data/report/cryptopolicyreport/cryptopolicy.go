// Package cryptopolicyreport is the part of a machine's report about Red
// Hat's system-wide crypto policy.
package cryptopolicyreport

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// Policy is Red Hat's system-wide crypto policy: its name, and the
// algorithms it allows, named and classified as the network scan names
// and classifies them (so "allowed here" and "offered by a server" can be
// compared directly).
type Policy struct {
	// Name is the policy as set ("DEFAULT:PQ"): Base ("DEFAULT") plus
	// SubPolicies (["PQ"]).
	Name        string   `json:"name"`
	Base        string   `json:"base"`
	SubPolicies []string `json:"sub_policies"`

	// What OpenSSL may use for TLS. When the policy sets no groups (RHEL
	// 8), TLSGroups is empty and TLSGroupsNote says OpenSSL's own defaults
	// apply.
	TLSVersions         []settingreport.Algorithm `json:"tls_versions"`
	TLSGroups           []settingreport.Algorithm `json:"tls_groups"`
	TLSGroupsNote       string                    `json:"tls_groups_note,omitempty"`
	TLSSignatureSchemes []settingreport.Algorithm `json:"tls_signature_schemes"`

	// What the OpenSSH server may use.
	SSHServerKeyExchange []settingreport.Algorithm `json:"ssh_server_key_exchange"`
	SSHServerHostKeys    []settingreport.Algorithm `json:"ssh_server_host_key_algorithms"`

	// What the other libraries may use, named and classified like the
	// lists above: GnuTLS's and NSS's key exchange groups, libssh's and the
	// OpenSSH client's key exchanges. A list is empty when the policy does
	// not set one (the library's own default then applies).
	GnuTLSGroups         []settingreport.Algorithm `json:"gnutls_groups"`
	NSSGroups            []settingreport.Algorithm `json:"nss_groups"`
	LibsshKeyExchange    []settingreport.Algorithm `json:"libssh_key_exchange"`
	SSHClientKeyExchange []settingreport.Algorithm `json:"ssh_client_key_exchange"`

	// Which of those lists the policy really sets, as the readiness
	// answer for that library needs to tell "none allowed" from "not set".
	GnuTLSSet    bool `json:"gnutls_set"`
	NSSSet       bool `json:"nss_set"`
	LibsshSet    bool `json:"libssh_set"`
	SSHClientSet bool `json:"ssh_client_set"`

	// KerberosTypes are the encryption types that Kerberos may use, and KerberosSet says
	// whether the policy sets them. Neither is there if Kerberos is not installed, or does
	// not follow the policy.
	KerberosTypes []settingreport.Algorithm `json:"kerberos_encryption_types"`
	KerberosSet   bool                      `json:"kerberos_set"`

	// Files are the policy files these come from.
	Files []string `json:"files"`
}

// StateFile is the file that names the policy in force.
const StateFile = "/etc/crypto-policies/state/current"

// InContainers is the crypto policy of an image or a container.
type InContainers struct {
	// Path is the file that names the policy: its place on the machine for an
	// image's and for one that a container has set itself, and in the container for
	// one that something mounted there changes.
	Path string `json:"path"`

	// Container names the container whose policy is not its image's: it was changed
	// there, or something is mounted over it (Podman does so on a machine in FIPS
	// mode). Libraries are those that follow the policy: the ones its programs have
	// loaded, or if it is not running all that it has. Both are empty for an image.
	Container string   `json:"container,omitempty"`
	Libraries []string `json:"libraries"`

	// OpenSSLConfigs are the openssl.cnf files that bring this policy in, for an
	// image. OpenSSL takes no notice of a policy without one.
	OpenSSLConfigs []string `json:"openssl_configs"`

	// NotFollowedIn is each image whose OpenSSL does not follow the policy, as
	// OPENSSL_CONF has it read another file that does not bring it in. The scan adds the
	// OpenSSLConfigs to the files it says the image hides, which is what is saved
	// (hostreport.ContainerImage).
	NotFollowedIn []containerpaths.Image `json:"-"`

	Policy *Policy `json:"policy"`
}

// AllowsTLS13 says whether the policy leaves TLS 1.3 on, without which there
// is no post-quantum key exchange in TLS, whatever groups it lists. A policy
// that names no versions has not switched it off.
func (p *Policy) AllowsTLS13() bool {
	return len(p.TLSVersions) == 0 || slices.ContainsFunc(p.TLSVersions, func(v settingreport.Algorithm) bool { return v.Name == "TLS 1.3" })
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	// What the crypto policy allows; the item is the algorithm's name.
	PartPolicyTLSVersion   = "crypto_policy_tls_version"
	PartPolicyTLSGroup     = "crypto_policy_tls_group"
	PartPolicyTLSScheme    = "crypto_policy_tls_signature_scheme"
	PartPolicySSHKex       = "crypto_policy_ssh_server_kex"
	PartPolicySSHHostKey   = "crypto_policy_ssh_server_host_key"
	PartPolicyGnuTLSGroup  = "crypto_policy_gnutls_group"
	PartPolicyNSSGroup     = "crypto_policy_nss_group"
	PartPolicyLibsshKex    = "crypto_policy_libssh_kex"
	PartPolicySSHClientKex = "crypto_policy_ssh_client_kex"
	PartPolicyKerberosType = "crypto_policy_kerberos_encryption_type"
)

// Followers are the TLS and SSH libraries, by the names the report gives them, that
// follow the crypto policy when they come from the distribution.
var Followers = []string{"OpenSSL", "GnuTLS", "NSS", "libssh"}
