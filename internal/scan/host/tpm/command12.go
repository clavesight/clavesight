//go:build freebsd || windows

package tpm

// Only the systems that can talk to a TPM 1.2 chip use this (FreeBSD and
// Windows, not Linux or macOS).

// command12 is the TPM 1.2 TPM_GetCapability for its version information.
var command12 = []byte{
	0x00, 0xc1, // no authorisation
	0, 0, 0, 18, // length
	0, 0, 0, 0x65, // TPM_GetCapability
	0, 0, 0, 0x1a, // TPM_CAP_VERSION_VAL
	0, 0, 0, 0, // nothing more to say
}
