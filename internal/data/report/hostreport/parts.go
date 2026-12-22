package hostreport

import "strconv"

// The parts of a host report the policy judges (see package judgement), and
// for each the function or field that gives its item. The part and item
// together decide the verdict; where the item alone would not (the same
// name can be judged differently as a server's or a client's), it is in the
// part.
const (
	PartLibrary       = "library"        // Library.Path
	PartWindowsCrypto = "windows_crypto" // the machine has one
	PartDiskVolume    = "disk_volume"    // EncryptedVolume.Device
	PartDiskUnlock    = "disk_unlock"    // DiskUnlockItem
	PartJava          = "java"           // Java.Path
	PartJavaCheck     = "java_check"     // CheckItem(Java.Path, check name)
	PartDotNetProgram = "dotnet_program" // DotNetProgram.Path
	PartGoProgram     = "go_program"     // GoProgram.Path
	PartGoCheck       = "go_check"       // CheckItem(GoProgram.Path, check name)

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

	// What sshd_config and ssh_config allow; the item is the algorithm's
	// name.
	PartSSHDKex      = "sshd_kex"
	PartSSHDHostAlgo = "sshd_host_key_algorithm"
	PartSSHDCipher   = "sshd_cipher"
	PartSSHDMAC      = "sshd_mac"
	PartSSHClientKex = "ssh_client_kex"
	PartSSHCipher    = "ssh_client_cipher"
	PartSSHMAC       = "ssh_client_mac"
	PartSSHDHostKey  = "sshd_host_key" // SSHHostKey.Path

	PartJavaLibrary   = "java_library"   // JavaLibraryItem (one archive can hold several)
	PartOpenSSHServer = "openssh_server" // SSHServer.Path
	PartOpenSSHClient = "openssh_client" // SSHClient.Path

	PartVPNKex       = "vpn_ipsec_kex" // the algorithm's name
	PartWireGuardKex = "wireguard_kex" // the algorithm's name

	PartHostCertKey       = "ssh_host_certificate_key"       // SSHHostCertificate.Path
	PartHostCertAuthority = "ssh_host_certificate_authority" // SSHHostCertificate.Path
	PartUserCA            = "ssh_user_ca"                    // AuthorityItem
	PartHostCA            = "ssh_host_ca"                    // AuthorityItem

	PartAuthorizedKind      = "authorized_key_kind"      // AuthorizedKeyKind.Key
	PartPoorAuthorized      = "poor_authorized_key"      // UserKey.Key, poor keys only
	PartAuthorizedAuthority = "authorized_authority_key" // AuthorizedAuthority.Key

	// SChannel's protocol versions are per side: ProtocolSideItem.
	PartSChannelProtocol = "schannel_protocol"
	PartSChannelSuite    = "schannel_cipher_suite"     // the entry's name
	PartSChannelGroup    = "schannel_group"            // the entry's name
	PartSChannelScheme   = "schannel_signature_scheme" // the entry's name
	PartSChannelKeySize  = "schannel_key_size"         // KeySizeItem

	// Certificates and keys; the item is the SHA-256 fingerprint unless
	// said otherwise. A certificate's role is fixed by the certificate, so
	// the fingerprint decides the verdict.
	PartTrustedRoot          = "trusted_root_key"
	PartMachineKey           = "machine_certificate_key"
	PartMachineSignature     = "machine_certificate_signature"
	PartChainRootKey         = "machine_chain_root_key"
	PartChainIntermediateKey = "machine_chain_intermediate_key"
	PartChainIntermediateSig = "machine_chain_intermediate_signature"
	PartCertificateFileKey   = "certificate_file_key"
	PartCertificateFileSig   = "certificate_file_signature"
	PartKeyFile              = "key_file" // KeyFileItem

	PartKernelHash    = "kernel_module_hash" // the hash's name
	PartKernelKey     = "kernel_key"         // KernelKeyItem
	PartSigningKey    = "signing_key"        // SigningKeyItem
	PartSecureBootKey = "secure_boot_key"    // SecureBootItem
)

// DiskUnlockItem is an encrypted volume's unlock method, as judged.
func DiskUnlockItem(device, method string) string { return device + ": " + method }

// CheckItem is one check of a program or installation, as judged.
func CheckItem(path, check string) string { return path + ": " + check }

// AuthorityItem is a trusted certificate authority key, as judged: the file
// that trusts it and what the key is.
func AuthorityItem(file, key string) string { return file + ": " + key }

// ProtocolSideItem is an SChannel protocol version for one side.
func ProtocolSideItem(name, side string) string { return name + " (" + side + ")" }

// KeySizeItem is an SChannel minimum key size, as judged.
func KeySizeItem(name string, bits int) string { return name + " " + strconv.Itoa(bits) }

// KeyFileItem is a private key in a file, as judged: the path and the key.
func KeyFileItem(path, key string) string { return path + ": " + key }

// KernelKeyItem is one of the kernel's keys, as judged.
func KernelKeyItem(keyring, name, key string) string {
	return keyring + ": " + name + " (" + key + ")"
}

// SigningKeyItem is a package-signing key, as judged: its manager,
// fingerprint and key, or where it is trusted if it has no fingerprint.
func SigningKeyItem(k SigningKey, key string) string {
	id := k.Fingerprint
	if id == "" && len(k.TrustedBy) > 0 {
		id = k.TrustedBy[0].File
	}
	return k.Manager + " " + id + " (" + key + ")"
}

// SecureBootItem is a Secure Boot key, as judged.
func SecureBootItem(variable, fingerprint string) string { return variable + ": " + fingerprint }

// KeyPart is the part a chain link's key is judged in: a root's or an
// intermediate's.
func (link CertificateLink) KeyPart() string {
	if link.Root {
		return PartChainRootKey
	}
	return PartChainIntermediateKey
}
