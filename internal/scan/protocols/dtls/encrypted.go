package dtls

// This file reads the encrypted part of a DTLS 1.3 server's first answer, which holds its
// certificate. The TLS scanner does the key exchange (tlsscan/tls13fetch.go) and hands the
// shared secret to the connection with Decrypt; from then on the connection gives it the
// messages decrypted.
//
// It differs from TLS 1.3 in these ways (RFC 9147):
//
//   - The keys are made with labels that start "dtls13", and from the messages as DTLS has
//     them, though without the numbers and pieces of its handshake header (section 5.2).
//   - An encrypted record has a short header of its own (section 4): a byte 001CSLEE, the
//     record's number in 1 or 2 bytes (S), and, if L is set, its length. EE are the last
//     bits of the epoch, which is 2 for the handshake. C says that a connection ID follows,
//     which is only so if it was asked for, and we do not ask.
//   - The record's number is hidden with a key of its own (section 4.2.3).
//
// Nothing is acknowledged, so the server sends its answer again until it gives up.

import (
	"crypto/aes"
	"encoding/binary"
	"errors"
	"hash"

	"golang.org/x/crypto/chacha20"

	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

const (
	// handshakeEpoch is the epoch of the records encrypted with the handshake keys.
	handshakeEpoch = 2
	// maxWaiting is how many encrypted records are kept until the keys are known. They come
	// with the ServerHello, or before it if the network changes the order.
	maxWaiting = 64
	// maxUndecipherable is how many records that cannot be decrypted end the reading, if
	// none could be. A single one is passed over, as DTLS says.
	maxUndecipherable = 8
	// hashedMessage is the type of the made-up message that stands for the first
	// ClientHello once the server has asked for another (RFC 8446, section 4.4.1).
	hashedMessage = 254
)

// encrypted is what a connection knows of the encrypted records.
type encrypted struct {
	// The bodies of the messages that the keys are made from, besides the ClientHello last
	// sent. The first two are nil if the server did not ask for a cookie in a DTLS 1.3 way.
	firstHello, retryRequest, serverHello []byte

	keys    *tlsscan.HandshakeKeys // nil until Decrypt
	chacha  bool                   // the record numbers are hidden with ChaCha20, not AES
	waiting [][]byte               // records that came before the keys were known
	next    uint64                 // the number after the highest seen
	opened  int                    // how many records were decrypted
	failed  int                    // and how many could not be
}

// Decrypt gives the connection what it needs to decrypt the rest of the server's answer.
func (c *conn) Decrypt(suite uint16, secret []byte) error {
	e := &c.encrypted
	keys, err := tlsscan.DTLSHandshakeKeys(suite, secret, func(newHash func() hash.Hash) []byte {
		hasher := newHash()
		if e.retryRequest != nil {
			first := newHash()
			first.Write(withHeader(handshakeClientHello, e.firstHello))
			hasher.Write(withHeader(hashedMessage, first.Sum(nil)))
			hasher.Write(withHeader(2, e.retryRequest))
		}
		hasher.Write(withHeader(handshakeClientHello, c.helloBody()))
		hasher.Write(withHeader(2, e.serverHello))
		return hasher.Sum(nil)
	})
	if err != nil {
		return err
	}
	e.keys, e.chacha = keys, tlsscan.IsChaCha20(suite)
	waiting := e.waiting
	e.waiting = nil
	for _, record := range waiting {
		if _, err := c.handleEncrypted(record); err != nil {
			return err
		}
	}
	return nil
}

// withHeader is a handshake message as the keys are made from: its type, length and body.
func withHeader(kind byte, body []byte) []byte {
	return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// isEncrypted13 says whether a packet starts with an encrypted record of DTLS 1.3.
func isEncrypted13(packet []byte) bool { return len(packet) > 0 && packet[0]>>5 == 1 }

// handleEncrypted reads the encrypted record at the start of a packet, and gives what
// follows it. One that is damaged ends the packet.
func (c *conn) handleEncrypted(packet []byte) (rest []byte, err error) {
	first := packet[0]
	numberSize, headerSize := 1, 2
	if first&0x08 != 0 {
		numberSize, headerSize = 2, 3
	}
	end := len(packet) // a record without a length is the packet's last
	if first&0x04 != 0 {
		headerSize += 2
		if len(packet) < headerSize {
			return nil, nil
		}
		end = headerSize + int(binary.BigEndian.Uint16(packet[headerSize-2:]))
	}
	const sample = 16 // the bytes of the content that the number is hidden with
	if first&0x10 != 0 || end > len(packet) || end < headerSize+sample {
		return nil, nil
	}
	record, rest := packet[:end], packet[end:]
	if c.answered != nil {
		c.answered.Store(true)
	}
	if first&0x03 != handshakeEpoch {
		return rest, nil // after the handshake
	}
	e := &c.encrypted
	if e.keys == nil {
		if len(e.waiting) < maxWaiting {
			e.waiting = append(e.waiting, append([]byte(nil), record...))
		}
		return rest, nil
	}

	mask, err := e.mask(record[headerSize : headerSize+sample])
	if err != nil {
		return nil, err
	}
	header := append([]byte(nil), record[:headerSize]...)
	low := uint64(0)
	for i := range numberSize {
		header[1+i] ^= mask[i]
		low = low<<8 | uint64(header[1+i])
	}
	number := fullNumber(low, 8*numberSize, e.next)
	kind, content, err := e.keys.Open(number, header, record[headerSize:])
	if err != nil {
		if e.failed++; e.opened == 0 && e.failed >= maxUndecipherable {
			return nil, errors.New("could not decrypt the server's handshake: the keys do not match")
		}
		return rest, nil
	}
	e.opened++
	e.next = max(e.next, number+1)
	switch kind {
	case recordAlert:
		if len(content) >= 2 {
			c.ready = append(c.ready, tlsRecord(recordAlert, content[:2])...)
		}
	case recordHandshake:
		return rest, c.handleHandshake(content)
	}
	return rest, nil // an acknowledgement, or padding
}

// mask is what a record's number is hidden with, made from the first bytes of its content.
func (e *encrypted) mask(sample []byte) ([]byte, error) {
	mask := make([]byte, aes.BlockSize)
	if e.chacha {
		stream, err := chacha20.NewUnauthenticatedCipher(e.keys.Numbers, sample[4:16])
		if err != nil {
			return nil, err
		}
		stream.SetCounter(binary.LittleEndian.Uint32(sample))
		stream.XORKeyStream(mask, mask)
		return mask, nil
	}
	block, err := aes.NewCipher(e.keys.Numbers)
	if err != nil {
		return nil, err
	}
	block.Encrypt(mask, sample)
	return mask, nil
}

// fullNumber works out a record's number from its last bits: the one nearest to the number
// expected next (RFC 9147, section 4.2.2).
func fullNumber(low uint64, bits int, expected uint64) uint64 {
	size := uint64(1) << bits
	number := expected&^(size-1) | low
	switch {
	case number > expected+size/2 && number >= size:
		return number - size
	case number+size/2 < expected:
		return number + size
	}
	return number
}
