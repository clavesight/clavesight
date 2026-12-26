package certread

// BER, the looser form of the encoding that certificates use. NSS (Firefox, pk12util), and
// Bouncy Castle and Microsoft's older tools, write keystores and lists of certificates in
// it. What is different:
//
//   - a length may be left open: 0x80 in its place, and two zero bytes at the end;
//   - a string of bytes may be written in pieces.
//
// Go reads DER only, so such data is written again as DER before it is read. A certificate
// in it is DER already, and stays as it is.

import (
	"bytes"
	"encoding/asn1"
	"errors"
)

// maxBERDepth is how deep structures in structures are followed: a keystore has about 15.
const maxBERDepth = 40

var errBER = errors.New("not valid BER")

// openLength is what stands for a length that is left open.
const openLength = 0x80

// toDER gives data with every open length closed, or data itself if none is open or it is
// not valid. What follows the first structure is left out.
func toDER(data []byte) []byte {
	if !bytes.Contains(data, []byte{openLength}) {
		return data
	}
	written, _, changed, err := closeLengths(data, 0)
	if err != nil || !changed {
		return data
	}
	return written
}

// closeLengths writes the structure at the start of data again, and gives what follows it.
// changed is false if it had no open length in it: written is then as it was.
func closeLengths(data []byte, depth int) (written, rest []byte, changed bool, err error) {
	if depth > maxBERDepth || len(data) < 2 || data[0]&0x1f == 0x1f { // no tag here takes two bytes
		return nil, nil, false, errBER
	}
	tag := data[0]
	const compound = 0x20
	if data[1] != openLength {
		var value asn1.RawValue
		rest, err := asn1.Unmarshal(data, &value)
		if err != nil {
			return nil, nil, false, errBER
		}
		if tag&compound == 0 {
			return value.FullBytes, rest, false, nil
		}
		var inside []byte
		for contents := value.Bytes; len(contents) > 0; {
			part, more, partChanged, err := closeLengths(contents, depth+1)
			if err != nil {
				return nil, nil, false, err
			}
			inside, contents, changed = append(inside, part...), more, changed || partChanged
		}
		if !changed {
			return value.FullBytes, rest, false, nil
		}
		return withLength(tag, inside), rest, true, nil
	}
	if tag&compound == 0 {
		return nil, nil, false, errBER
	}
	inside, pieces := []byte{}, []byte{}
	for data = data[2:]; !bytes.HasPrefix(data, []byte{0, 0}); {
		part, more, _, err := closeLengths(data, depth+1)
		if err != nil {
			return nil, nil, false, err
		}
		if tag == asn1.TagOctetString|compound {
			var piece asn1.RawValue
			if _, err := asn1.Unmarshal(part, &piece); err != nil || piece.Tag != asn1.TagOctetString {
				return nil, nil, false, errBER
			}
			pieces = append(pieces, piece.Bytes...)
		}
		inside, data = append(inside, part...), more
	}
	if tag == asn1.TagOctetString|compound { // the pieces become one string
		return withLength(asn1.TagOctetString, pieces), data[2:], true, nil
	}
	return withLength(tag, inside), data[2:], true, nil
}

// withLength writes one structure.
func withLength(tag byte, contents []byte) []byte {
	size := []byte{}
	for n := len(contents); n > 0; n >>= 8 {
		size = append([]byte{byte(n)}, size...)
	}
	switch {
	case len(contents) == 0:
		size = []byte{0}
	case len(contents) >= 0x80:
		size = append([]byte{0x80 | byte(len(size))}, size...)
	}
	return append(append([]byte{tag}, size...), contents...)
}

// joined gives the bytes of a string whose kind only its place tells ("[0]"), which BER can
// have in pieces.
func joined(value asn1.RawValue) ([]byte, error) {
	if !value.IsCompound {
		return value.Bytes, nil
	}
	pieces, err := Children(value.Bytes, 1)
	if err != nil {
		return nil, err
	}
	all := []byte{}
	for _, piece := range pieces {
		if piece.Class != asn1.ClassUniversal || piece.Tag != asn1.TagOctetString || piece.IsCompound {
			return nil, errBER
		}
		all = append(all, piece.Bytes...)
	}
	return all, nil
}
