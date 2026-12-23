package java

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// groupClass writes a class file as Java's compiler would for a class that
// fills arrays of NamedGroup, one for each list. A long constant, which takes
// two places, comes first.
func groupClass(owner string, lists ...[]string) []byte {
	big := binary.BigEndian
	pool, count := []byte{5, 0, 0, 0, 0, 0, 0, 0, 7}, uint16(3)
	add := func(data ...byte) uint16 {
		pool = append(pool, data...)
		count++
		return count - 1
	}
	text := func(s string) uint16 {
		return add(append(big.AppendUint16([]byte{constantText}, uint16(len(s))), s...)...)
	}
	pair := func(kind byte, a, b uint16) uint16 {
		return add(big.AppendUint16(big.AppendUint16([]byte{kind}, a), b)...)
	}
	class := add(big.AppendUint16([]byte{constantClass}, text(owner))...)
	kind := text("L" + owner + ";")

	code := []byte{0x12, 1} // something before
	for _, list := range lists {
		code = append(code, pushNumber(len(list))...)
		code = big.AppendUint16(append(code, opAnewarray), class)
		for i, name := range list {
			field := pair(constantField, class, pair(constantNameAndType, text(name), kind))
			code = append(append(code, opDup), pushNumber(i)...)
			code = append(big.AppendUint16(append(code, opGetstatic), field), opAastore)
		}
	}
	// "new NamedGroup[0]", as in list.toArray(new NamedGroup[0]).
	code = append(big.AppendUint16(append(code, opIconst0, opAnewarray), class), 0xB6)

	file := []byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61}
	return append(append(big.AppendUint16(file, count), pool...), code...)
}

// modulesFile writes a lib/modules file holding one class, after others.
func modulesFile(order binary.AppendByteOrder, folder, name string, class []byte) []byte {
	names := "\x00java/lang\x00" + folder + "\x00" + name + "\x00class\x00"
	at := func(s string) byte { return byte(strings.Index(names, "\x00"+s+"\x00") + 1) }
	locations := []byte{0} // an empty one
	offsets := []byte{}
	entry := func(folder, name string, offset, size int) {
		offsets = order.AppendUint32(offsets, uint32(len(locations)))
		locations = append(locations, 9<<3|1, 7, 7, attributeFolder<<3, at(folder), attributeName<<3, at(name),
			attributeOffset<<3|1, byte(offset>>8), byte(offset), attributeSize<<3|1, byte(size>>8), byte(size), 0)
	}
	entry("java/lang", name, 0, 3) // the same name in another package
	entry(folder, name, 3, len(class))
	offsets = order.AppendUint32(offsets, 1<<30) // one that leads nowhere

	table := len(offsets) / 4
	file := []byte{}
	for _, n := range []uint32{modulesMagic, 1<<16 | 1, 0, uint32(table), uint32(table), uint32(len(locations)), uint32(len(names))} {
		file = order.AppendUint32(file, n)
	}
	file = append(file, make([]byte, 4*table)...) // the redirects, which are not used
	file = append(append(append(file, offsets...), locations...), names...)
	return append(append(file, "abc"...), class...)
}

// The lists seen in real Javas (see defaultgroups.go), and changed ones.
var (
	fipsList    = []string{"SECP256_R1", "SECP384_R1", "SECP521_R1"}
	classicList = []string{"X25519", "SECP256_R1", "SECP384_R1", "SECP521_R1", "X448", "FFDHE_2048", "FFDHE_3072"}
	hybridList  = append([]string{"X25519MLKEM768"}, classicList...)
)

func TestHybridByDefault(t *testing.T) {
	const now, before = "sun/security/ssl/NamedGroup", "sun/security/ssl/SupportedGroupsExtension$NamedGroup"
	short := groupClass(now, hybridList)
	short = bytes.Replace(short, []byte{opBipush, 8, opAnewarray}, []byte{opBipush, 9, opAnewarray}, 1)
	for name, test := range map[string]struct {
		class []byte
		want  scalar.Tri
	}{
		"on (25.0.5, 27)":            {groupClass(now, hybridList), scalar.Yes},
		"absent (17, 21)":            {groupClass(now, classicList), scalar.No},
		"with a FIPS list (11)":      {groupClass(now, fipsList, classicList), scalar.No},
		"Java 8":                     {groupClass(before, fipsList, fipsList), scalar.No},
		"on, with a FIPS list":       {groupClass(now, fipsList, hybridList), scalar.Yes},
		"on in Java 8":               {groupClass(before, fipsList, append([]string{"X25519MLKEM768"}, fipsList...)), scalar.Yes},
		"one of two lists":           {groupClass(now, classicList, hybridList), scalar.Unknown},
		"the other of two":           {groupClass(now, hybridList, classicList), scalar.Unknown},
		"longer than what was read":  {short, scalar.Unknown},
		"another class's list":       {groupClass("com/example/NamedGroup", hybridList), scalar.Unknown},
		"no list":                    {groupClass(now), scalar.Unknown},
		"not a class":                {[]byte("X25519MLKEM768 and x25519"), scalar.Unknown},
		"cut off among the constant": {groupClass(now, hybridList)[:60], scalar.Unknown},
		"nothing":                    {nil, scalar.Unknown},
	} {
		if got := hybridByDefault(test.class); got != test.want {
			t.Errorf("%s: got %v, want %v", name, got, test.want)
		}
	}
}

// Bytecode that is not what the compiler writes for such a list is not
// followed, and a class cut off anywhere does no harm.
func TestGroupListsNotFollowed(t *testing.T) {
	const owner = "sun/security/ssl/NamedGroup"
	good := groupClass(owner, classicList)
	if len(groupLists(good)) != 1 {
		t.Fatal("the unchanged class")
	}
	at := bytes.Index(good, []byte{opAnewarray}) + 3 // the first entry: dup, 0, getstatic, two bytes, aastore
	for what, offset := range map[string]int{"dup": 0, "place": 1, "getstatic": 2, "field": 4, "aastore": 5} {
		changed := bytes.Clone(good)
		changed[at+offset] ^= 0x40
		if lists := groupLists(changed); len(lists) != 0 {
			t.Errorf("another %s: %v", what, lists)
		}
	}
	for end := range good {
		if got := hybridByDefault(good[:end]); got == scalar.Yes {
			t.Errorf("cut off at %d: %v", end, got)
		}
	}
	unknown := bytes.Clone(good)
	unknown[10] = 99 // the kind of the first constant
	if lists := groupLists(unknown); len(lists) != 0 {
		t.Errorf("an unknown kind of constant: %v", lists)
	}
	// A list of another class's fields in an array of groups.
	mixed := constantPool{{}, {kind: constantField, first: 9, second: 9}}
	if class, name := mixed.field(1); class != "" || name != "" {
		t.Errorf("references that lead nowhere: %q %q", class, name)
	}
}

func TestClassFromModules(t *testing.T) {
	const name = "NamedGroup$SupportedGroups"
	class := groupClass("sun/security/ssl/NamedGroup", hybridList)
	little := modulesFile(binary.LittleEndian, tlsPackage, name, class)
	compressed := bytes.Replace(little, []byte{attributeOffset<<3 | 1, 0, 3, attributeSize<<3 | 1}, []byte{attributeOffset << 3, 3, attributeCompressed << 3, 9}, 1)
	newer := bytes.Clone(little)
	newer[6] = 2 // version 2.1
	older := bytes.Clone(little)
	older[4] = 0 // version 1.0
	huge := bytes.Clone(little)
	copy(huge[16:], "\xff\xff\xff\xff") // the table's length
	for what, test := range map[string]struct {
		file []byte
		name string
		want []byte
	}{
		"as on most machines":     {little, name, class},
		"the other byte order":    {modulesFile(binary.BigEndian, tlsPackage, name, class), name, class},
		"not there":               {little, "SupportedGroupsExtension$SupportedGroups", nil},
		"part of a name":          {little, "NamedGroup", nil},
		"compressed":              {compressed, name, nil},
		"version 1.0":             {older, name, class},
		"version 2":               {newer, name, nil},
		"an impossible size":      {huge, name, nil},
		"cut off in the index":    {little[:80], name, nil},
		"cut off in the class":    {little[:len(little)-1], name, nil},
		"some other kind of file": {[]byte(strings.Repeat("x25519 ", 20)), name, nil},
		"empty":                   {nil, name, nil},
	} {
		if got := classFromModules(bytes.NewReader(test.file), tlsPackage, test.name); !bytes.Equal(got, test.want) {
			t.Errorf("%s: got %d bytes, want %d", what, len(got), len(test.want))
		}
	}
}

// Damaged files must not make the readers crash or hang.
func FuzzModulesFile(f *testing.F) {
	const name = "NamedGroup$SupportedGroups"
	f.Add(modulesFile(binary.LittleEndian, tlsPackage, name, groupClass("sun/security/ssl/NamedGroup", fipsList, hybridList)))
	f.Add(modulesFile(binary.BigEndian, tlsPackage, name, groupClass("sun/security/ssl/NamedGroup", classicList)))
	f.Fuzz(func(t *testing.T, file []byte) {
		hybridByDefault(classFromModules(bytes.NewReader(file), tlsPackage, name))
	})
}

func FuzzGroupClass(f *testing.F) {
	f.Add(groupClass("sun/security/ssl/NamedGroup", fipsList, hybridList))
	f.Fuzz(func(t *testing.T, class []byte) { hybridByDefault(class) })
}
