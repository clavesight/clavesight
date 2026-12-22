package openvpn

// This file protects control packets with a server's shared key, for
// servers set up with "tls-auth" or "tls-crypt". Both use the same key file
// ("openvpn --genkey"): 256 bytes, being two pairs of a 64-byte cipher key
// and a 64-byte HMAC key.
//
//	tls-auth:   opcode+session | HMAC | replay ID, time | rest
//	            (HMAC, SHA-1 unless the server's "auth" says otherwise,
//	            over: replay ID, time, opcode+session, rest)
//	tls-crypt:  opcode+session | replay ID, time | HMAC-SHA256 tag | rest, encrypted
//	            (tag over everything but itself, unencrypted; AES-256-CTR,
//	            with the start of the tag as the IV)
//
// The key is only ever used to talk to the server; it is not reported.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/util/textfile"
)

// Key is the contents of a key file.
type Key [256]byte

// LoadKey reads an "OpenVPN Static key V1" file. The key may also be pasted
// from a client configuration (between <tls-auth> or <tls-crypt> tags).
func LoadKey(path string) (*Key, error) {
	data, err := textfile.ReadFile(path) // PowerShell may have saved it
	if err != nil {
		return nil, err
	}
	text := string(data)
	_, after, found := strings.Cut(text, "-----BEGIN OpenVPN Static key V1-----")
	body, _, ended := strings.Cut(after, "-----END OpenVPN Static key V1-----")
	if !found || !ended {
		if strings.Contains(text, "tls-crypt-v2") {
			return nil, errors.New("a tls-crypt-v2 key is not supported yet")
		}
		return nil, errors.New("not an OpenVPN static key file")
	}
	bytes, err := hex.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil || len(bytes) != len(Key{}) {
		return nil, errors.New("the key in the file is damaged")
	}
	key := Key(bytes)
	return &key, nil
}

// Protection is one way a server may protect its control packets. The zero
// value (nil pointer) means not at all.
type Protection struct {
	Name            string // "tls-crypt", or "tls-auth" with its digest
	encrypt         bool
	digest          func() hash.Hash
	send, receive   []byte // HMAC keys
	sendC, receiveC []byte // cipher keys (tls-crypt)
	replayID        uint32
}

// Protections lists the ways to try with a key, the usual ones first. A
// server's key direction is usually 0 (the client's 1), may be 1, or may
// not be given at all.
func Protections(key *Key) []Protection {
	pair := func(n int) (cipherKey, hmacKey []byte) {
		return key[n*128 : n*128+64], key[n*128+64 : n*128+128]
	}
	c0, h0 := pair(0)
	c1, h1 := pair(1)

	list := []Protection{{Name: "tls-crypt", encrypt: true, digest: sha256.New,
		send: h1[:32], receive: h0[:32], sendC: c1[:32], receiveC: c0[:32]}}
	digests := []struct {
		name string
		new  func() hash.Hash
		size int
	}{{"SHA1", sha1.New, 20}, {"SHA256", sha256.New, 32}, {"SHA512", sha512.New, 64}}
	for _, direction := range []struct{ send, receive []byte }{{h1, h0}, {h0, h0}, {h0, h1}} {
		for _, d := range digests {
			list = append(list, Protection{Name: "tls-auth " + d.name, digest: d.new,
				send: direction.send[:d.size], receive: direction.receive[:d.size]})
		}
	}
	return list
}

func (p *Protection) mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(p.digest, key)
	for _, part := range parts {
		m.Write(part)
	}
	return m.Sum(nil)
}

// ctr encrypts or decrypts (the same operation in counter mode).
func ctr(key, tag, data []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // the key is always 32 bytes
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, tag[:aes.BlockSize]).XORKeyStream(out, data)
	return out
}

// headerSize is the opcode and session ID, which stay in front.
const headerSize = 9

// wrap protects a plain packet for sending.
func (p *Protection) wrap(packet []byte) []byte {
	if p == nil {
		return packet
	}
	p.replayID++
	header, rest := packet[:headerSize], packet[headerSize:]
	replay := binary.BigEndian.AppendUint32(nil, p.replayID)
	replay = binary.BigEndian.AppendUint32(replay, uint32(time.Now().Unix()))
	out := append([]byte(nil), header...)
	if p.encrypt {
		tag := p.mac(p.send, header, replay, rest)
		out = append(append(out, replay...), tag...)
		return append(out, ctr(p.sendC, tag, rest)...)
	}
	out = append(out, p.mac(p.send, replay, header, rest)...)
	return append(append(out, replay...), rest...)
}

// unwrap checks a received packet and gives back the plain one.
func (p *Protection) unwrap(data []byte) ([]byte, error) {
	if p == nil {
		return data, nil
	}
	bad := errors.New("a packet that does not match the key")
	size := p.digest().Size()
	if len(data) < headerSize+8+size {
		return nil, bad
	}
	header := data[:headerSize]
	var replay, tag, rest []byte
	if p.encrypt {
		replay, tag = data[headerSize:headerSize+8], data[headerSize+8:headerSize+8+size]
		rest = ctr(p.receiveC, tag, data[headerSize+8+size:])
		if !hmac.Equal(tag, p.mac(p.receive, header, replay, rest)) {
			return nil, bad
		}
	} else {
		tag, replay = data[headerSize:headerSize+size], data[headerSize+size:headerSize+size+8]
		rest = data[headerSize+size+8:]
		if !hmac.Equal(tag, p.mac(p.receive, replay, header, rest)) {
			return nil, bad
		}
	}
	return append(append([]byte(nil), header...), rest...), nil
}
