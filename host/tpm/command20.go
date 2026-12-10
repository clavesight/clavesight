//go:build linux || freebsd || windows

package tpm

// Only the systems that can talk to a TPM 2.0 chip use this (not macOS).

// command20 is TPM2_GetCapability for the eight fixed properties from
// "manufacturer" (0x105) to "firmware version 2" (0x10C).
var command20 = []byte{
	0x80, 0x01, // no authorisation
	0, 0, 0, 22, // length
	0, 0, 0x01, 0x7a, // TPM2_GetCapability
	0, 0, 0, 6, // TPM properties
	0, 0, 0x01, 0x05, // the first one wanted
	0, 0, 0, 8, // how many
}
