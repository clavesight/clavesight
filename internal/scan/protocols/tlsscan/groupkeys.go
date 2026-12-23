package tlsscan

// This file makes the keys for a TLS 1.3 key exchange: a public one to send,
// and the shared secret once the server has answered with its own.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// The post-quantum groups we can make keys for (the ordinary ones are in
// tlsreport).
const (
	groupMLKEM768           uint16 = 0x0201
	groupMLKEM1024          uint16 = 0x0202
	groupSecP256r1MLKEM768  uint16 = 0x11EB
	groupX25519MLKEM768     uint16 = 0x11EC
	groupSecP384r1MLKEM1024 uint16 = 0x11ED
)

// groupKey is our half of a key exchange.
type groupKey struct {
	share keyShare
	// secret works out the shared secret from the key share the server sent.
	secret func(peer []byte) ([]byte, error)
}

// errNoGroupKey means that we cannot make a key for a group: Go has no
// ML-KEM-512, and no Brainpool curves.
var errNoGroupKey = errors.New("no key can be made for this group")

// newGroupKey makes a fresh key for a group.
//
// The two halves of a hybrid, and of its secret, are in the order of its name,
// except that X25519MLKEM768 has ML-KEM first (draft-ietf-tls-ecdhe-mlkem).
func newGroupKey(group uint16) (*groupKey, error) {
	switch group {
	case tlsreport.GroupX25519:
		return joinHalves(group, curveHalf(ecdh.X25519()))
	case tlsreport.GroupSecp256r1:
		return joinHalves(group, curveHalf(ecdh.P256()))
	case tlsreport.GroupSecp384r1:
		return joinHalves(group, curveHalf(ecdh.P384()))
	case tlsreport.GroupSecp521r1:
		return joinHalves(group, curveHalf(ecdh.P521()))
	case groupMLKEM768:
		return joinHalves(group, mlkem768Half)
	case groupMLKEM1024:
		return joinHalves(group, mlkem1024Half)
	case groupX25519MLKEM768:
		return joinHalves(group, mlkem768Half, curveHalf(ecdh.X25519()))
	case groupSecP256r1MLKEM768:
		return joinHalves(group, curveHalf(ecdh.P256()), mlkem768Half)
	case groupSecP384r1MLKEM1024:
		return joinHalves(group, curveHalf(ecdh.P384()), mlkem1024Half)
	}
	return nil, errNoGroupKey
}

// half is one algorithm of a group (its only one, if it is no hybrid).
type half struct {
	public   []byte
	peerSize int // the length of what the server sends for it
	secret   func(peer []byte) ([]byte, error)
}

// joinHalves makes the key of a group from the makers of its halves, in order.
func joinHalves(group uint16, makers ...func() (half, error)) (*groupKey, error) {
	halves, public, size := []half{}, []byte{}, 0
	for _, newHalf := range makers {
		made, err := newHalf()
		if err != nil {
			return nil, err
		}
		halves = append(halves, made)
		public = append(public, made.public...)
		size += made.peerSize
	}
	secret := func(peer []byte) ([]byte, error) {
		if len(peer) != size {
			return nil, fmt.Errorf("the server's key share for group 0x%04X has the wrong length", group)
		}
		joined := []byte{}
		for _, h := range halves {
			part, err := h.secret(peer[:h.peerSize])
			if err != nil {
				return nil, fmt.Errorf("the server's key share for group 0x%04X is not valid: %w", group, err)
			}
			joined, peer = append(joined, part...), peer[h.peerSize:]
		}
		return joined, nil
	}
	return &groupKey{share: keyShare{Group: group, PublicKey: public}, secret: secret}, nil
}

// curveHalf makes an elliptic curve key.
func curveHalf(curve ecdh.Curve) func() (half, error) {
	return func() (half, error) {
		own, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return half{}, err
		}
		public := own.PublicKey().Bytes()
		return half{public: public, peerSize: len(public), secret: func(peer []byte) ([]byte, error) {
			key, err := curve.NewPublicKey(peer)
			if err != nil {
				return nil, err
			}
			return own.ECDH(key)
		}}, nil
	}
}

func mlkem768Half() (half, error) {
	own, err := mlkem.GenerateKey768()
	if err != nil {
		return half{}, err
	}
	return half{public: own.EncapsulationKey().Bytes(), peerSize: mlkem.CiphertextSize768, secret: own.Decapsulate}, nil
}

func mlkem1024Half() (half, error) {
	own, err := mlkem.GenerateKey1024()
	if err != nil {
		return half{}, err
	}
	return half{public: own.EncapsulationKey().Bytes(), peerSize: mlkem.CiphertextSize1024, secret: own.Decapsulate}, nil
}
