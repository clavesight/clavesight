package sshscan

// This file is the client side of the SSH scanner: it reads what an SSH
// *client* offers when it connects to clavesight in listening mode
// (clavesight -listen).
//
// An SSH connection starts the same way in both directions (see
// kexinit.go): each side sends a banner line and then a KEXINIT message
// listing every algorithm it supports, in order of preference. So reading
// a client is the server scan's first step with the roles swapped: send
// our banner, read the client's banner and KEXINIT, and hang up. There are
// no host keys to fetch, because clients do not have any.

import (
	"bufio"
	"io"
	"strings"
)

// serverBanner is the banner we send to clients. Clients wait for it
// before sending their KEXINIT.
const serverBanner = "SSH-2.0-clavesight\r\n"

// ClientReport is the result of reading one SSH client's opening messages.
type ClientReport struct {
	// ClientBanner is the text line the client introduced itself with,
	// for example "SSH-2.0-OpenSSH_10.0". It usually names the software.
	ClientBanner string `json:"client_banner"`

	// KeyExchange lists the key exchange algorithms the client offers, in
	// its order of preference.
	KeyExchange []AlgorithmReport `json:"key_exchange"`

	// HostKeyAlgorithms lists the algorithms the client accepts for the
	// server's host key, in its order of preference.
	HostKeyAlgorithms []AlgorithmReport `json:"host_key_algorithms"`

	// ExtensionMarkers lists protocol features the client signals in its
	// key exchange list (these are not algorithms).
	ExtensionMarkers []AlgorithmReport `json:"extension_markers"`

	// Encryption, MAC and Compression list the ciphers, message
	// authentication codes and compression methods the client offers, in
	// its order of preference (see symmetric.go).
	Encryption  []AlgorithmReport `json:"encryption"`
	MAC         []AlgorithmReport `json:"mac"`
	Compression []AlgorithmReport `json:"compression"`

	// Compliant summarises everything the security policy classified as
	// recommended or acceptable, grouped in the same way as NonCompliant.
	Compliant []string `json:"compliant"`
	// NonCompliant summarises everything classified as non-compliant by
	// the security policy; NotCoveredByPolicy lists anything the policy
	// does not cover.
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`
}

// ScanClient sends our banner through writer, then reads the client's
// banner and KEXINIT from reader. Problems are listed in the report rather
// than returned as an error. The caller closes the connection afterwards.
//
// reader and writer are normally the same network connection. reader is
// a bufio.Reader so the caller can first peek at the opening bytes (to
// tell SSH from TLS) without losing them.
func ScanClient(reader *bufio.Reader, writer io.Writer) *ClientReport {
	report := &ClientReport{
		KeyExchange:        []AlgorithmReport{},
		HostKeyAlgorithms:  []AlgorithmReport{},
		ExtensionMarkers:   []AlgorithmReport{},
		Encryption:         []AlgorithmReport{},
		MAC:                []AlgorithmReport{},
		Compression:        []AlgorithmReport{},
		NonCompliant:       []string{},
		NotCoveredByPolicy: []string{},
		Notes: []string{
			"Algorithms are listed in the client's order of preference.",
			"The host key algorithms are those the client accepts from servers. Clients often put the types of keys they already know for this server first.",
			"clavesight hung up after reading the client's KEXINIT, so the client will report a failed connection.",
		},
		Problems: []string{},
	}

	if _, err := writer.Write([]byte(serverBanner)); err != nil {
		report.Problems = append(report.Problems, "could not send our banner: "+err.Error())
		return report
	}

	banner, err := readBanner(reader)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	report.ClientBanner = banner
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		report.Problems = append(report.Problems, "the client only speaks SSH version 1 (banner "+banner+"), which clavesight does not decode")
		return report
	}

	payload, err := readPacket(reader)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	kex, err := parseKexInit(payload)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	report.KeyExchange, report.HostKeyAlgorithms, report.ExtensionMarkers = describeKexInit(kex)
	report.Encryption, report.MAC, report.Compression = describeSymmetric(kex)
	return report
}
