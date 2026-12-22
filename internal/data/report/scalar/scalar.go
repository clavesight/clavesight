// Package scalar holds the small value types that records use where a plain
// Go string, bool or int would say too little in the results file.
//
// The results file (record format 3 and later) has two rules these types
// keep:
//
//   - A value that can be unknown is written as null, never left out and never
//     written as false or 0. A true or false means the scan found out; null
//     means it did not, or the question does not apply.
//   - Ports and sizes are numbers.
//
// Each type also reads what earlier formats wrote (a port as text, "yes" and
// "no" as words), so an old results file is still read correctly. Writing
// always uses the format 3 spelling.
package scalar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Seconds gives a length of time in seconds, to the millisecond, as reports
// write it. Duration.Seconds adds the whole seconds and the fraction as two
// floating-point numbers, which can turn 2.119 into 2.1189999999999998; one
// division gives the number nearest to 2.119, which is written as "2.119".
func Seconds(d time.Duration) float64 {
	return float64(d.Round(time.Millisecond).Milliseconds()) / 1000
}

// Port is a TCP or UDP port number. The zero value means no port is known,
// and is written as null.
type Port int

// String gives the port as text, as an address or a message needs it ("" for
// no port).
func (p Port) String() string {
	if p == 0 {
		return ""
	}
	return strconv.Itoa(int(p))
}

// ParsePort reads a port written as text. It gives 0 for anything that is not
// a number from 1 to 65535.
func ParsePort(text string) Port {
	number, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || number < 1 || number > 65535 {
		return 0
	}
	return Port(number)
}

// MarshalJSON writes a port as a number, and no port as null.
func (p Port) MarshalJSON() ([]byte, error) {
	if p == 0 {
		return []byte("null"), nil
	}
	return []byte(strconv.Itoa(int(p))), nil
}

// UnmarshalJSON reads a number, or the text of one (as formats 1 and 2
// wrote it), or null. Text that is not a port is read as no port.
func (p *Port) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		*p = ParsePort(text)
		return nil
	}
	if string(data) == "null" {
		*p = 0
		return nil
	}
	var number int
	if err := json.Unmarshal(data, &number); err != nil {
		return err
	}
	*p = ParsePort(strconv.Itoa(number))
	return nil
}

// Tri is a yes or no that may not be known. The zero value is Unknown, so a
// field that was never filled in reads as unknown, not as no. It is written as
// true, false or null.
type Tri int8

// The three values. Unknown also stands for "does not apply".
const (
	Unknown Tri = iota
	No
	Yes
)

// Of turns a known true or false into a Tri.
func Of(known bool) Tri {
	if known {
		return Yes
	}
	return No
}

// IsYes and IsNo say that the scan found out, and what it found. Neither is
// true of Unknown.
func (t Tri) IsYes() bool { return t == Yes }
func (t Tri) IsNo() bool  { return t == No }

// YesNo gives "yes", "no" or "unknown", for reports and messages.
func (t Tri) YesNo() string {
	switch t {
	case Yes:
		return "yes"
	case No:
		return "no"
	}
	return "unknown"
}

// OnOff gives "on", "off" or "unknown".
func (t Tri) OnOff() string {
	switch t {
	case Yes:
		return "on"
	case No:
		return "off"
	}
	return "unknown"
}

// MarshalJSON writes true, false or null.
func (t Tri) MarshalJSON() ([]byte, error) {
	switch t {
	case Yes:
		return []byte("true"), nil
	case No:
		return []byte("false"), nil
	}
	return []byte("null"), nil
}

// UnmarshalJSON reads true, false or null, and the words formats 1 and 2
// wrote: "yes" and "on", "no" and "off", and "unknown", "not applicable" or
// nothing for unknown.
func (t *Tri) UnmarshalJSON(data []byte) error {
	switch text := string(bytes.TrimSpace(data)); text {
	case "true":
		*t = Yes
	case "false":
		*t = No
	case "null":
		*t = Unknown
	default:
		var word string
		if err := json.Unmarshal(data, &word); err != nil {
			return fmt.Errorf("a yes or no is true, false, null or a word, not %s", text)
		}
		*t = ParseTri(word)
	}
	return nil
}

// ParseTri reads a yes or no written as a word, as the scanners and formats 1
// and 2 wrote it: "yes", "on" and "true" are Yes; "no", "off" and "false" are
// No; anything else ("unknown", "not applicable", nothing) is Unknown.
func ParseTri(word string) Tri {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "yes", "on", "true":
		return Yes
	case "no", "off", "false":
		return No
	}
	return Unknown
}

// Bits is the size of a key or other quantity measured in bits (or, for one
// field, bytes), where 0 means there is none or it is not known. It is
// written as a number, and as null when it is 0.
type Bits int

// MarshalJSON writes the number, or null for 0.
func (b Bits) MarshalJSON() ([]byte, error) {
	if b == 0 {
		return []byte("null"), nil
	}
	return []byte(strconv.Itoa(int(b))), nil
}

// UnmarshalJSON reads a number or null (null and a missing value are 0).
func (b *Bits) UnmarshalJSON(data []byte) error {
	if string(bytes.TrimSpace(data)) == "null" {
		*b = 0
		return nil
	}
	var number int
	if err := json.Unmarshal(data, &number); err != nil {
		return err
	}
	*b = Bits(number)
	return nil
}
