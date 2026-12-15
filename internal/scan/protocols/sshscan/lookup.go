package sshscan

// This file looks up SSH algorithms by name, for other parts of clavesight
// that read names from configuration files rather than from a server's
// KEXINIT. The host scan uses it for Red Hat's crypto policy, so that an
// algorithm allowed by the configuration and one offered on the wire get
// the same primitives and classification.

import (
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"golang.org/x/crypto/ssh"
)

// ParsePublicKeyFile describes the key in an OpenSSH public key file, such
// as /etc/ssh/ssh_host_ed25519_key.pub ("ssh-ed25519 AAAA... comment"). The
// host scan uses it for a server's own host keys. ok is false if the file
// holds no key.
func ParsePublicKeyFile(data []byte) (report sshreport.HostKeyReport, ok bool) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return sshreport.HostKeyReport{}, false
	}
	return describeHostKey(key), true
}

// ParsePublicKeyBlob describes a public key in SSH's binary form, as
// OpenSSH and PuTTY private key files keep it in clear beside the private
// part. ok is false if the bytes are not a key.
func ParsePublicKeyBlob(blob []byte) (report sshreport.HostKeyReport, ok bool) {
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return sshreport.HostKeyReport{}, false
	}
	return describeHostKey(key), true
}
