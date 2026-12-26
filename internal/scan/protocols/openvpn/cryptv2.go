package openvpn

// This file is for "tls-crypt-v2", where every client has a key of its own. Its packets are
// protected as those of tls-crypt are. In its first packet it sends its key too, sealed with
// a key that only the server has:
//
//	opcode 10+session | replay ID, time | tag | rest, encrypted | sealed key
//
//	sealed key:  HMAC-SHA256 tag | client's key, metadata, encrypted | length of it all
//	             (tag over the length, the client's key and the metadata; AES-256-CTR, with
//	             the start of the tag as the IV)
//
// A client's key file ("openvpn --genkey tls-crypt-v2-client") holds its key and the sealed
// one, and the server's file ("--genkey tls-crypt-v2-server") a cipher key and an HMAC key.
// With a client's key a server can be scanned, and that client read in listening mode. With
// the server's key, both can be done for every client: for a scan, a client's key is made.
//
// A server that keeps nothing about a client until it has answered once wants the sealed key
// a second time, with the client's next packet. The client says that it can do that by the
// number its replay IDs start from, and the server asks for it in its first packet. One with
// "force-cookie" answers no other clients.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"time"
)

const (
	// opHardResetClientV3 opens the exchange of a client with such a key.
	opHardResetClientV3 = 10

	// opControlWithKey is opControl with the sealed key after it.
	opControlWithKey = 11

	// canSendAgain is what the replay IDs of a client start from that can send its key twice.
	canSendAgain = 0x0f000000

	clientKeyType = "OpenVPN tls-crypt-v2 client key"
	serverKeyType = "OpenVPN tls-crypt-v2 server key"

	// serverKeySize is the server's cipher key and HMAC key, of which 32 bytes each are used.
	serverKeySize = 128

	lengthSize = 2
	// minSealed is a sealed key with no metadata, and maxSealed is OpenVPN's own limit.
	minSealed = sha256.Size + sharedSize + lengthSize
	maxSealed = 1024
)

// parseCryptV2 reads the key in the text of a file. is says whether there is one of these.
func parseCryptV2(text []byte) (key *Key, is bool, err error) {
	damaged := errors.New("the tls-crypt-v2 key in the file is damaged")
	for block, rest := pem.Decode(text); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case clientKeyType:
			if len(block.Bytes) < sharedSize+minSealed {
				return nil, true, damaged
			}
			key := &Key{shared: [sharedSize]byte(block.Bytes), sealed: block.Bytes[sharedSize:]}
			if sealedSize(key.sealed) != len(key.sealed) {
				return nil, true, damaged
			}
			return key, true, nil
		case serverKeyType:
			if len(block.Bytes) != serverKeySize {
				return nil, true, damaged
			}
			return &Key{server: block.Bytes}, true, nil
		}
	}
	return nil, false, nil
}

// sealedSize gives the length of the sealed key at the end of a packet, 0 if there is none.
func sealedSize(data []byte) int {
	if len(data) < minSealed {
		return 0
	}
	size := int(binary.BigEndian.Uint16(data[len(data)-lengthSize:]))
	if size < minSealed || size > min(len(data), maxSealed) {
		return 0
	}
	return size
}

// unseal gives the client's key in a sealed one. ok is false if it is not of this server.
func unseal(server, sealed []byte) (client [sharedSize]byte, ok bool) {
	if len(server) != serverKeySize || len(sealed) < minSealed {
		return client, false
	}
	length := sealed[len(sealed)-lengthSize:]
	tag, body := sealed[:sha256.Size], sealed[sha256.Size:len(sealed)-lengthSize]
	open := ctr(server[:32], tag, body)
	if !hmac.Equal(tag, sealTag(server, length, open)) {
		return client, false
	}
	return [sharedSize]byte(open), true
}

func sealTag(server []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, server[64:96])
	for _, part := range parts {
		m.Write(part)
	}
	return m.Sum(nil)
}

// seal makes the sealed copy of a client's key, as "openvpn --genkey" does.
func seal(server []byte, client [sharedSize]byte) []byte {
	const timestamp = 1 // the kind of metadata: when the key was made
	open := append(client[:], timestamp)
	open = binary.BigEndian.AppendUint64(open, uint64(time.Now().Unix()))
	length := binary.BigEndian.AppendUint16(nil, uint16(sha256.Size+len(open)+lengthSize))
	tag := sealTag(server, length, open)
	return append(append(tag, ctr(server[:32], tag, open)...), length...)
}

// forClient gives the protection of a client with a tls-crypt-v2 key: the key's own, or one
// made with the server's.
func (k *Key) forClient() Protection {
	shared, sealed := k.shared, k.sealed
	if k.server != nil {
		rand.Read(shared[:]) // it never fails
		sealed = seal(k.server, shared)
	}
	protection := tlsCrypt(shared)
	protection.Name, protection.sealed = "tls-crypt-v2", sealed
	return protection
}

// forServer gives the protection that a server uses with the client whose first packet
// this is.
func (k *Key) forServer(reset []byte) (Protection, error) {
	if k == nil || k.sealed == nil && k.server == nil {
		return Protection{}, errors.New("the client protects its packets with a key of its own (tls-crypt-v2): give that key, or its server's, with --openvpn-key FILE")
	}
	shared := k.shared
	if k.server != nil {
		opened, ok := unseal(k.server, reset[len(reset)-sealedSize(reset):])
		if !ok {
			return Protection{}, errNotTheKey
		}
		shared = opened
	}
	protection := tlsCrypt(shared).reversed()
	protection.Name = "tls-crypt-v2"
	return protection, nil
}

// carriesKey says whether a packet with this opcode has the sealed key after it.
func carriesKey(opcode byte) bool { return opcode == opHardResetClientV3 || opcode == opControlWithKey }

// wantsKeyAgain reads what comes with a server's first packet: numbers of two bytes each,
// being a type, a length, and that many bytes. Type 1 holds the flags, of which one asks for
// the key.
func wantsKeyAgain(payload []byte) bool {
	const flagsType, flagSendAgain = 1, 1
	for len(payload) >= 4 {
		kind, size := binary.BigEndian.Uint16(payload), int(binary.BigEndian.Uint16(payload[2:]))
		payload = payload[4:]
		if len(payload) < size {
			return false
		}
		if kind == flagsType && size == 2 {
			return binary.BigEndian.Uint16(payload)&flagSendAgain != 0
		}
		payload = payload[size:]
	}
	return false
}

// withoutSealed takes the sealed key off a client's packet.
func withoutSealed(data []byte) []byte {
	if len(data) > 0 && carriesKey(data[0]>>3) {
		return data[:len(data)-sealedSize(data)]
	}
	return data
}
