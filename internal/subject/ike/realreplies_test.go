package ike

import (
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// The stand-in server of scan_test.go is written with this package's own
// numbers and functions, so a wrong number would be wrong on both sides and no
// test would see it. These are the bytes that real servers sent in answer to a
// scan, on 2026-12-22, and numbers written out from the IANA registry.
const (
	// FortiOS 8.0.3, set to AES-256, SHA-256, ECP-384 and ML-KEM-768.
	fortiGateAccepts = "" +
		"fbf115e85e7484151fade774ac98338021202220000000000000012c2200003800000034010100050300000c0100000c800e01000300000802000005" +
		"030000080300000c0300000804000014000000080600002428000068001400001ddd0c6ebbbb9558f78db76770ca691ba284d7366c0642de3279de3b" +
		"2d63ce1f764ba19f1bed050ed7f86cb56570904eb6f4ed257da11862e8524c73166ef77f49a390aae6b4959881d14f9f2a1395f388e574dfecf35d16" +
		"3debaeb75fb6aa7b2b00001476e4400f68c3c2639b11b5b2d666e38f290000148299031757a36082c6a621de000000002900001c000040043c4a1984" +
		"ed6cfa6477eec7747ec696ad69221e862900001c00004005a39089547e60040abe5ed24f2679de063d87c371290000080000402e0000000800004036"
	// The same, asking for its own group (20, ECP-384) in place of ours.
	fortiGateWantsItsGroup = "c06b7903a0b41c7900000000000000002920222000000000000000260000000a000000110014"
	// Windows Server 2028 preview (build 29706), as installed.
	windowsAccepts = "" +
		"fb0d92f10121c51fc64ff5e20a5210312120222000000000000001682200002c00000028020100040300000801000003030000080300000203000008" +
		"02000002000000080400000228000088000200007f71c65fc81a45ae0e1561a184f62cb35b098a953f6232e5d7e1d24eef33a1fe86402fed90e10b1b" +
		"311f6fa2f9cd38535ac3a46b2d72e49f92eea1d861198e4ec894021021de40c1d2e1a2ac5db0e1585b11ae3afd55834e53468ded0d143eeafeea730d" +
		"3b10a8b0d8eab04f7feec5bfa7a13a7fa20431937744a98c4f5203d5290000342456d103be29db42b3f25ff19df9610f90c00c085a356e782f19380b" +
		"5e0013ffac8e245d09a4334d298f0b44d4dc04e02900001c00004004913803cd7ad5eb283efd39d48381d13f184fab272b00001c00004005289339da" +
		"fc7dd147bbc1cba9eccef3609ef83a8e2b0000181e2b516905991c7d7c96fcbfb587e4610000000900000014fb1de3cdf341b7ea16b7e5be0855f120"
	// The same server, accepting an IKEv1 offer.
	windowsAcceptsIKEv1 = "" +
		"a8c5d5b6accdf972004938cf6fe7bbf00110020000000000000000d00d00003800000001000000010000002c01010001000000242001000080010005" +
		"800200028004000280030003800b0001000c0004000070800d0000181e2b516905991c7d7c96fcbfb587e461000000090d0000144a131c8107035845" +
		"5c5728f20e95452f0d00001490cb80913ebb696e086381b5ec427b1f0d0000144048b7d56ebce88525e7de7f00d6c2d30d000014fb1de3cdf341b7ea" +
		"16b7e5be0855f12000000014e3a5966a76379fe707228231e5ce8652"
)

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRealReplies(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		chosen      []transform // type, IANA number, key length
		group       uint16
		notifies    []uint16
	}{
		{"FortiGate", fortiGateAccepts, []transform{{1, 12, 256}, {2, 5, 0}, {3, 12, 0}, {4, 20, 0}, {6, 36, 0}}, 20, []uint16{16388, 16389, 16430, 16438}},
		{"FortiGate wants its group", fortiGateWantsItsGroup, nil, 0, []uint16{17}},
		{"Windows", windowsAccepts, []transform{{1, 3, 0}, {3, 2, 0}, {2, 2, 0}, {4, 2, 0}}, 2, []uint16{16388, 16389}},
	} {
		response, err := parseIKEv2Message(unhex(t, c.reply))
		if err != nil || !response.IsResponse || response.MajorVersion != 2 {
			t.Fatalf("%s: %+v, error %v", c.name, response, err)
		}
		var chosen []transform
		if response.Chosen != nil {
			chosen = response.Chosen.Transforms
		}
		if !reflect.DeepEqual(chosen, c.chosen) || response.KeyExchangeGroup != c.group {
			t.Errorf("%s chose %v with group %d", c.name, chosen, response.KeyExchangeGroup)
		}
		notifies := []uint16{}
		for _, n := range response.Notifies {
			notifies = append(notifies, n.Type)
		}
		if !reflect.DeepEqual(notifies, c.notifies) {
			t.Errorf("%s: notifies %v, want %v", c.name, notifies, c.notifies)
		}
	}
	// Whose choice has ML-KEM in it.
	if got, _ := parseIKEv2Message(unhex(t, fortiGateAccepts)); !choseMLKEM(got.Chosen.Transforms) {
		t.Error("the FortiGate's ML-KEM was not seen")
	}
	if got, _ := parseIKEv2Message(unhex(t, windowsAccepts)); choseMLKEM(got.Chosen.Transforms) {
		t.Error("ML-KEM was seen in Windows' answer, which has none")
	}
	wanted, _ := parseIKEv2Message(unhex(t, fortiGateWantsItsGroup))
	if n, found := wanted.findNotify(notifyInvalidKEPayload); !found || !reflect.DeepEqual(n.Data, []byte{0, 20}) {
		t.Errorf("the group it asks for: %+v", n)
	}
}

// TestNumbersAsPublished has the numbers this package sends and looks for as
// the standards give them: the IANA registries of IKEv2 and, for IKEv1, RFC
// 2408.
func TestNumbersAsPublished(t *testing.T) {
	for name, c := range map[string][2]int{
		"SA payload": {payloadSA, 33}, "KE payload": {payloadKeyExchange, 34}, "CERTREQ payload": {payloadCertificateRequest, 38},
		"nonce payload": {payloadNonce, 40}, "notify payload": {payloadNotify, 41}, "vendor ID payload": {payloadVendorID, 43},
		"IKE_SA_INIT": {exchangeIKESAInit, 34}, "initiator flag": {flagInitiator, 0x08}, "response flag": {flagResponse, 0x20},
		"key length attribute":  {attributeKeyLength, 14},
		"INVALID_MAJOR_VERSION": {notifyInvalidMajorVersion, 5}, "INVALID_SYNTAX": {notifyInvalidSyntax, 7},
		"NO_PROPOSAL_CHOSEN": {notifyNoProposalChosen, 14}, "INVALID_KE_PAYLOAD": {notifyInvalidKEPayload, 17},
		"COOKIE": {notifyCookie, 16390}, "IKEV2_FRAGMENTATION_SUPPORTED": {notifyFragmentationSupported, 16430},
		"SIGNATURE_HASH_ALGORITHMS": {notifySignatureHashAlgorithms, 16431}, "USE_PPK": {notifyUsePPK, 16435},
		"INTERMEDIATE_EXCHANGE_SUPPORTED": {notifyIntermediateExchangeAllow, 16438},
		"IKEv1 SA payload":                {ikev1PayloadSA, 1}, "IKEv1 notification payload": {ikev1PayloadNotification, 11},
		"IKEv1 main mode": {ikev1ExchangeMainMode, 2}, "IKEv1 informational": {ikev1ExchangeInfo, 5}, "IKEv1 NO-PROPOSAL-CHOSEN": {ikev1NoProposalChosen, 14},
	} {
		if c[0] != c[1] {
			t.Errorf("%s is %d, want %d", name, c[0], c[1])
		}
	}
	for id, name := range map[uint16]string{35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"} {
		if a, found := ikereport.FindAlgorithm(ikereport.PostQuantumKeyExchanges, id, 0); !found || a.Name != name {
			t.Errorf("key exchange %d is %q, want %s", id, a.Name, name)
		}
	}
	// ECP-256, -384 and -521, Curve25519 and Curve448, with the sizes of
	// their public keys.
	for id, size := range map[uint16]int{19: 64, 20: 96, 21: 132, 31: 32, 32: 56, 14: 256} {
		if got := keyExchangeSize(id); got != size {
			t.Errorf("group %d has a key of %d bytes, want %d", id, got, size)
		}
	}
}

func TestRealIKEv1Reply(t *testing.T) {
	if said, enabled := describeIKEv1Reply(unhex(t, windowsAcceptsIKEv1)); !enabled {
		t.Errorf("Windows accepted IKEv1, but: %s", said)
	}
	// An IKEv2 reply is none.
	if said, enabled := describeIKEv1Reply(unhex(t, windowsAccepts)); enabled || said != "" {
		t.Errorf("an IKEv2 reply: %q, %v", said, enabled)
	}
}
