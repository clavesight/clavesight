package sshscan

// This file describes the symmetric part of SSH: the ciphers that encrypt
// the connection, the MACs that check each message has not been changed,
// and compression.
//
// They do not decide whether a connection is post-quantum (only the key
// exchange does), but they are part of the cryptography a server or
// client uses, so the reports, the JSON and the CBOM list them all, and
// the policy rates them as it rates the ciphers of TLS cipher suites.
//
// The KEXINIT message gives each list twice: once for data sent from the
// client to the server, once for the other way. They are almost always
// the same. The report has one list of each, in the order given for
// client to server, with anything offered in one direction only added at
// the end and marked (see mergeDirections).

import "strings"

// Directions, for an algorithm offered one way only.
const (
	directionClientToServer = "client to server only"
	directionServerToClient = "server to client only"
)

// cipherPrimitives gives the building blocks of each SSH cipher, using
// the same names as TLS and IKE so one policy rates them all.
var cipherPrimitives = map[string][]string{
	"chacha20-poly1305@openssh.com": {"ChaCha20-Poly1305"},
	"aes128-gcm@openssh.com":        {"AES-128", "GCM"},
	"aes256-gcm@openssh.com":        {"AES-256", "GCM"},
	"AEAD_AES_128_GCM":              {"AES-128", "GCM"}, // RFC 5647
	"AEAD_AES_256_GCM":              {"AES-256", "GCM"},
	"aes128-ctr":                    {"AES-128", "CTR"},
	"aes192-ctr":                    {"AES-192", "CTR"},
	"aes256-ctr":                    {"AES-256", "CTR"},
	"aes128-cbc":                    {"AES-128", "CBC"},
	"aes192-cbc":                    {"AES-192", "CBC"},
	"aes256-cbc":                    {"AES-256", "CBC"},
	"rijndael-cbc@lysator.liu.se":   {"AES-256", "CBC"}, // an old name for aes256-cbc
	"camellia128-ctr":               {"Camellia-128", "CTR"},
	"camellia192-ctr":               {"Camellia-192", "CTR"},
	"camellia256-ctr":               {"Camellia-256", "CTR"},
	"camellia128-cbc":               {"Camellia-128", "CBC"},
	"camellia192-cbc":               {"Camellia-192", "CBC"},
	"camellia256-cbc":               {"Camellia-256", "CBC"},
	"twofish128-ctr":                {"Twofish", "CTR"},
	"twofish192-ctr":                {"Twofish", "CTR"},
	"twofish256-ctr":                {"Twofish", "CTR"},
	"twofish-cbc":                   {"Twofish", "CBC"},
	"twofish128-cbc":                {"Twofish", "CBC"},
	"twofish192-cbc":                {"Twofish", "CBC"},
	"twofish256-cbc":                {"Twofish", "CBC"},
	"serpent128-ctr":                {"Serpent", "CTR"},
	"serpent192-ctr":                {"Serpent", "CTR"},
	"serpent256-ctr":                {"Serpent", "CTR"},
	"serpent128-cbc":                {"Serpent", "CBC"},
	"serpent192-cbc":                {"Serpent", "CBC"},
	"serpent256-cbc":                {"Serpent", "CBC"},
	"3des-ctr":                      {"3DES", "CTR"},
	"3des-cbc":                      {"3DES", "CBC"},
	"blowfish-ctr":                  {"Blowfish", "CTR"},
	"blowfish-cbc":                  {"Blowfish", "CBC"},
	"cast128-ctr":                   {"CAST-128", "CTR"},
	"cast128-cbc":                   {"CAST-128", "CBC"},
	"idea-ctr":                      {"IDEA", "CTR"},
	"idea-cbc":                      {"IDEA", "CBC"},
	"des-cbc":                       {"DES", "CBC"},
	"des-cbc@ssh.com":               {"DES", "CBC"},
	"arcfour":                       {"RC4"},
	"arcfour128":                    {"RC4"},
	"arcfour256":                    {"RC4"},
	"none":                          {"NULL-cipher"},
}

// cipherDetails describes the ciphers whose names do not say enough.
var cipherDetails = map[string]string{
	"chacha20-poly1305@openssh.com": "ChaCha20 with Poly1305 (authenticated: no separate MAC)",
	"aes128-gcm@openssh.com":        "AES-128 in GCM mode (authenticated: no separate MAC)",
	"aes256-gcm@openssh.com":        "AES-256 in GCM mode (authenticated: no separate MAC)",
	"AEAD_AES_128_GCM":              "AES-128 in GCM mode (authenticated: no separate MAC)",
	"AEAD_AES_256_GCM":              "AES-256 in GCM mode (authenticated: no separate MAC)",
	"rijndael-cbc@lysator.liu.se":   "AES-256 in CBC mode (an old name)",
	"arcfour":                       "RC4",
	"arcfour128":                    "RC4, first 1536 bytes dropped",
	"arcfour256":                    "RC4, first 1536 bytes dropped",
	"none":                          "no encryption",
}

// macPrimitives gives the building blocks of each SSH MAC. The "-etm"
// forms (encrypt-then-MAC) use the same building blocks: they check the
// encrypted message rather than the plain one, which is safer, and say so
// in their description.
var macPrimitives = map[string][]string{
	"hmac-sha2-256":                  {"HMAC-SHA-256"},
	"hmac-sha2-512":                  {"HMAC-SHA-512"},
	"hmac-sha256@ssh.com":            {"HMAC-SHA-256"},
	"hmac-sha512@ssh.com":            {"HMAC-SHA-512"},
	"hmac-sha1":                      {"HMAC-SHA-1"},
	"hmac-sha1-96":                   {"HMAC-SHA-1"},
	"hmac-md5":                       {"HMAC-MD5"},
	"hmac-md5-96":                    {"HMAC-MD5"},
	"hmac-ripemd160":                 {"HMAC-RIPEMD-160"},
	"hmac-ripemd160@openssh.com":     {"HMAC-RIPEMD-160"},
	"umac-64@openssh.com":            {"UMAC-64"},
	"umac-128@openssh.com":           {"UMAC-128"},
	"AEAD_AES_128_GCM":               {"GCM"}, // RFC 5647: the cipher checks the message itself
	"AEAD_AES_256_GCM":               {"GCM"},
	"none":                           {"NULL-MAC"},
	"hmac-sha2-256-etm@openssh.com":  {"HMAC-SHA-256"},
	"hmac-sha2-512-etm@openssh.com":  {"HMAC-SHA-512"},
	"hmac-sha1-etm@openssh.com":      {"HMAC-SHA-1"},
	"hmac-sha1-96-etm@openssh.com":   {"HMAC-SHA-1"},
	"hmac-md5-etm@openssh.com":       {"HMAC-MD5"},
	"hmac-md5-96-etm@openssh.com":    {"HMAC-MD5"},
	"hmac-ripemd160-etm@openssh.com": {"HMAC-RIPEMD-160"},
	"umac-64-etm@openssh.com":        {"UMAC-64"},
	"umac-128-etm@openssh.com":       {"UMAC-128"},
}

// compressionDetails describes the compression methods. Compression is
// not cryptography, so it has no building blocks and is not rated; it is
// listed because it is part of what the two sides agree.
var compressionDetails = map[string]string{
	"none":             "no compression",
	"zlib":             "zlib compression from the start",
	"zlib@openssh.com": "zlib compression, started only after the user has logged in",
}

// describeCipher gives the description of a cipher name.
func describeCipher(name string) string {
	if detail, found := cipherDetails[name]; found {
		return detail
	}
	primitives := cipherPrimitives[name]
	switch len(primitives) {
	case 0:
		return "unknown"
	case 1:
		return primitives[0]
	}
	return primitives[0] + " in " + primitives[1] + " mode"
}

// describeMAC gives the description of a MAC name.
func describeMAC(name string) string {
	switch name {
	case "none":
		return "no integrity check"
	case "AEAD_AES_128_GCM", "AEAD_AES_256_GCM":
		return "checked by the AES-GCM cipher itself"
	}
	primitives := macPrimitives[name]
	if len(primitives) == 0 {
		return "unknown"
	}
	description := primitives[0]
	if strings.HasSuffix(name, "-96") || strings.Contains(name, "-96-") {
		description += ", cut to 96 bits"
	}
	if strings.Contains(name, "-etm@") {
		description += ", encrypt-then-MAC"
	}
	return description
}

// describeCompression gives the description of a compression name.
func describeCompression(name string) string {
	if detail, found := compressionDetails[name]; found {
		return detail
	}
	return "unknown"
}

// describeSymmetric turns the cipher, MAC and compression lists of a
// KEXINIT message into the report's lists. It is used for servers and, in
// listening mode, clients.
func describeSymmetric(kex *kexInit) (encryption, macs, compression []AlgorithmReport) {
	encryption = []AlgorithmReport{}
	for _, entry := range mergeDirections(kex.EncryptionClientToServer, kex.EncryptionServerToClient) {
		encryption = append(encryption, AlgorithmReport{
			Name:        entry.name,
			Description: describeCipher(entry.name),
			Direction:   entry.direction,
			Primitives:  cipherPrimitives[entry.name],
		})
	}
	macs = []AlgorithmReport{}
	for _, entry := range mergeDirections(kex.MACClientToServer, kex.MACServerToClient) {
		macs = append(macs, AlgorithmReport{
			Name:        entry.name,
			Description: describeMAC(entry.name),
			Direction:   entry.direction,
			Primitives:  macPrimitives[entry.name],
		})
	}
	compression = []AlgorithmReport{}
	for _, entry := range mergeDirections(kex.CompressionClientToServer, kex.CompressionServerToClient) {
		compression = append(compression, AlgorithmReport{
			Name:        entry.name,
			Description: describeCompression(entry.name),
			Direction:   entry.direction,
		})
	}
	return encryption, macs, compression
}

// directedName is an algorithm name with the direction it is offered in,
// or "" when it is offered both ways.
type directedName struct {
	name      string
	direction string
}

// mergeDirections makes one list from the two directions of a KEXINIT
// list: the client-to-server names in their order, then any name offered
// only from server to client. A name missing from one direction is marked
// with the direction it is offered in.
func mergeDirections(clientToServer, serverToClient []string) []directedName {
	merged := []directedName{}
	for _, name := range clientToServer {
		direction := ""
		if !contains(serverToClient, name) {
			direction = directionClientToServer
		}
		merged = append(merged, directedName{name, direction})
	}
	for _, name := range serverToClient {
		if !contains(clientToServer, name) {
			merged = append(merged, directedName{name, directionServerToClient})
		}
	}
	return merged
}

// symmetricPrimitives lists every building block of the ciphers and MACs
// above, for AllPrimitives.
func symmetricPrimitives() []string {
	all := []string{}
	for _, primitives := range cipherPrimitives {
		all = append(all, primitives...)
	}
	for _, primitives := range macPrimitives {
		all = append(all, primitives...)
	}
	return all
}

// symmetricNames lists the cipher and MAC names above, for
// AllAlgorithmNames.
func symmetricNames() []string {
	names := []string{}
	for name := range cipherPrimitives {
		names = append(names, name)
	}
	for name := range macPrimitives {
		names = append(names, name)
	}
	return names
}
