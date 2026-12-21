package sshkey

// The post-quantum SSH key type of OpenSSH 10.4 and later: ML-DSA-44 and
// Ed25519 together ("ssh-mldsa44-ed25519"). Go's ssh package does not know
// it, so this file reads such a key far enough to describe it: the type, the
// SHA256 fingerprint (the hash of the key's wire form, as "ssh-keygen -l"
// gives) and the algorithm. Nothing is verified, as nothing is signed here.
//
// The wire form is two SSH strings: the type name, then the public key, which
// is the ML-DSA-44 key (1312 bytes) followed by the Ed25519 key (32 bytes).

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MLDSA44Ed25519 is the key type's name, and Algorithm the name Clavesight
// gives its algorithm: the ML-DSA half decides the answer, as for the
// OpenPGP composite keys (see certinfo.KeyPrimitives).
const (
	MLDSA44Ed25519    = "ssh-mldsa44-ed25519"
	CompositeName     = "ML-DSA-44+Ed25519"
	compositeKeyBytes = 1312 + 32
)

// compositeKey is such a key, kept as its wire form. It is an ssh.PublicKey
// so that it can be described like any other, but it cannot check a
// signature.
type compositeKey struct{ blob []byte }

func (k compositeKey) Type() string    { return MLDSA44Ed25519 }
func (k compositeKey) Marshal() []byte { return k.blob }
func (compositeKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("sshkey: ssh-mldsa44-ed25519 signatures are not checked")
}

// parseComposite reads the wire form of an ssh-mldsa44-ed25519 key. ok is
// false for any other bytes, or for a key of the wrong size.
func parseComposite(blob []byte) (ssh.PublicKey, bool) {
	name, rest, ok := readString(blob)
	if !ok || string(name) != MLDSA44Ed25519 {
		return nil, false
	}
	key, rest, ok := readString(rest)
	if !ok || len(rest) != 0 || len(key) != compositeKeyBytes {
		return nil, false
	}
	return compositeKey{blob: bytes.Clone(blob)}, true
}

// readString reads one SSH string (a four-byte length, then the bytes).
func readString(b []byte) (value, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// parseCompositeLine finds an ssh-mldsa44-ed25519 key in a line of a public
// key file ("ssh-mldsa44-ed25519 AAAA... comment"), which an authorized_keys
// line may begin with options. options is what came before the key type.
func parseCompositeLine(line string) (key ssh.PublicKey, options string, ok bool) {
	at := strings.Index(line, MLDSA44Ed25519+" ")
	if at < 0 {
		return nil, "", false
	}
	fields := strings.Fields(line[at:])
	if len(fields) < 2 {
		return nil, "", false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, "", false
	}
	key, ok = parseComposite(blob)
	return key, line[:at], ok
}
