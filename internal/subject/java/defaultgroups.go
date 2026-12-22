package java

// Reading the key exchange groups that a Java's TLS offers when nothing says
// otherwise (no -Djdk.tls.namedGroups). No settings file has them: they are a
// list in Java's own code, in the class that also reads that property:
//
//	groups = new NamedGroup[] { NamedGroup.X25519MLKEM768, NamedGroup.X25519, ... };
//
// The compiled class is read, not run. Checked against javap with (December
// 2026) Oracle's 27.0.1.0.3 and 25.0.5.1 and Temurin's 25.0.5.1, which list
// X25519MLKEM768 first, and Temurin's 21.0.13.1, 17.0.21.1, 11.0.33.1 and
// 1.8.0_514, which do not have it. Each did as its list says when it connected to
// Clavesight as a client and was scanned as a server; so did AlmaLinux's
// 25.0.5.1 as a server, which has the group.
//
// Java 8 and 11 have two such lists: the first is for the FIPS mode their TLS
// once had, which hardly anybody used.

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// tlsPackage is where Java's own TLS code is.
const tlsPackage = "sun/security/ssl"

// groupListClasses are the classes the list may be in: Java 21 and later, and
// before.
var groupListClasses = []string{"NamedGroup$SupportedGroups", "SupportedGroupsExtension$SupportedGroups"}

// The names of the groups' fields in Java's code.
const (
	hybridGroupField  = catalogue.HybridGroup
	classicGroupField = "X25519"
)

// hybridByDefault says whether the class's default list has the hybrid group:
// Unknown unless the class is as expected, so that a Java that does it another
// way is never given an answer by guesswork.
func hybridByDefault(class []byte) scalar.Tri {
	lists := groupLists(class)
	if len(lists) == 0 {
		return scalar.Unknown
	}
	last := slices.Contains(lists[len(lists)-1], hybridGroupField)
	for _, list := range lists[:len(lists)-1] {
		// The list for the old FIPS mode has neither group. If another list
		// disagrees with the last, something chooses between them.
		hybrid := slices.Contains(list, hybridGroupField)
		if (hybrid || slices.Contains(list, classicGroupField)) && hybrid != last {
			return scalar.Unknown
		}
	}
	if last {
		return scalar.Yes
	}
	return scalar.No
}

// The bytecode that fills an array. "new NamedGroup[] { A, B }" is compiled to
//
//	iconst_2; anewarray NamedGroup
//	dup; iconst_0; getstatic A; aastore
//	dup; iconst_1; getstatic B; aastore
const (
	opIconst0   = 0x03 // iconst_1 to iconst_5 follow
	opBipush    = 0x10 // a number from 6 to 127, in the next byte
	opAastore   = 0x53
	opDup       = 0x59
	opGetstatic = 0xB2 // and the field, two bytes
	opAnewarray = 0xBD // and the class, two bytes
)

// groupLists gives the lists of groups in a class's code, each as the names of
// their fields. It gives none if any of them could not be followed to its end.
func groupLists(class []byte) [][]string {
	constants, code, ok := readConstants(class)
	if !ok {
		return nil
	}
	lists := [][]string{}
	for i := 0; i+3 <= len(code); i++ {
		if code[i] != opAnewarray || !isGroupClass(constants.className(binary.BigEndian.Uint16(code[i+1:]))) {
			continue
		}
		list := []string{}
		for rest := code[i+3:]; ; {
			after, found := bytes.CutPrefix(rest, append([]byte{opDup}, pushNumber(len(list))...))
			if !found || len(after) < 4 || after[0] != opGetstatic || after[3] != opAastore {
				break
			}
			owner, field := constants.field(binary.BigEndian.Uint16(after[1:]))
			if !isGroupClass(owner) {
				break
			}
			list = append(list, field)
			rest = after[4:]
		}
		if len(list) == 0 {
			continue // an array filled some other way, from the property
		}
		if !bytes.HasSuffix(code[:i], pushNumber(len(list))) {
			return nil // the array is longer than what was followed
		}
		lists = append(lists, list)
	}
	return lists
}

// isGroupClass says whether a class is NamedGroup, which was once inside
// SupportedGroupsExtension.
func isGroupClass(name string) bool {
	return name == tlsPackage+"/NamedGroup" || name == tlsPackage+"/SupportedGroupsExtension$NamedGroup"
}

// pushNumber gives the bytecode for a small number.
func pushNumber(n int) []byte {
	if n <= 5 {
		return []byte{opIconst0 + byte(n)}
	}
	return []byte{opBipush, byte(n)}
}

// constant is one entry of a class file's constant pool: a text, or up to two
// references to other entries.
type constant struct {
	kind   byte
	first  uint16
	second uint16
	text   string
}

type constantPool []constant

// The kinds of constant that are followed.
const (
	constantText        = 1
	constantClass       = 7  // first: its name
	constantField       = 9  // first: its class, second: its name and type
	constantNameAndType = 12 // first: the name
)

// constantSizes are the sizes of the other parts of each kind of constant,
// after the byte that gives the kind. A text's comes with it.
var constantSizes = map[byte]int{3: 4, 4: 4, 5: 8, 6: 8, constantClass: 2, 8: 2, constantField: 4, 10: 4, 11: 4,
	constantNameAndType: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}

// readConstants reads a class file's constant pool, and gives what follows it.
func readConstants(class []byte) (constantPool, []byte, bool) {
	if len(class) < 10 || binary.BigEndian.Uint32(class) != 0xCAFEBABE {
		return nil, nil, false
	}
	count := int(binary.BigEndian.Uint16(class[8:]))
	pool, rest := make(constantPool, count), class[10:]
	for i := 1; i < count; i++ {
		if len(rest) < 3 {
			return nil, nil, false
		}
		c := constant{kind: rest[0], first: binary.BigEndian.Uint16(rest[1:])}
		size, known := constantSizes[c.kind]
		if c.kind == constantText {
			size, known = 2+int(c.first), true
		}
		if !known || len(rest) < 1+size {
			return nil, nil, false
		}
		switch c.kind {
		case constantText:
			c.text = string(rest[3 : 1+size])
		case constantField:
			c.second = binary.BigEndian.Uint16(rest[3:])
		}
		pool[i] = c
		rest = rest[1+size:]
		if c.kind == 5 || c.kind == 6 {
			i++ // a long or a double takes two places
		}
	}
	return pool, rest, true
}

// get gives a constant if it is of that kind, else an empty one, whose
// references lead nowhere (place 0 is never used).
func (p constantPool) get(i uint16, kind byte) constant {
	if int(i) >= len(p) || p[i].kind != kind {
		return constant{}
	}
	return p[i]
}

// className gives the name of the class constant i.
func (p constantPool) className(i uint16) string {
	return p.get(p.get(i, constantClass).first, constantText).text
}

// field gives the class and the name of the field constant i.
func (p constantPool) field(i uint16) (class, name string) {
	field := p.get(i, constantField)
	return p.className(field.first), p.get(p.get(field.second, constantNameAndType).first, constantText).text
}
