// Package tpm says which TPM (security chip) a machine has: its version,
// maker, vendor string (the nearest thing to a model name) and firmware.
//
// It is information only. A TPM does not make a machine more or less ready
// by being there; what matters is what uses it.
//
// The chip is asked with one fixed "get capability" command, which only
// reads these properties: no keys are listed, used or changed. Linux reads
// a TPM 1.2's answer from /sys instead (read_linux.go), and Windows sends
// the command through its TPM service, tbs.dll (read_windows.go).
package tpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// Info describes the TPM. Anything the chip would not say is empty.
type Info struct {
	Version      string `json:"version"` // "1.2" or "2.0"
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"` // the maker's "vendor string"
	Firmware     string `json:"firmware,omitempty"`
	// Note says why details are missing.
	Note string `json:"note,omitempty"`
}

// String is the TPM on one line, for example
// "TPM 2.0, IFX SLB9670, firmware 7.85.17.51968".
func (i Info) String() string {
	text := "TPM " + i.Version
	if name := strings.TrimSpace(i.Manufacturer + " " + i.Model); name != "" {
		text += ", " + name
	}
	if i.Firmware != "" {
		text += ", firmware " + i.Firmware
	}
	return text
}

var errReply = errors.New("the TPM's answer could not be read")

// succeeded checks the ten-byte header both versions' replies start with:
// a tag, the length and a result code (0 is success).
func succeeded(reply []byte) bool {
	return len(reply) >= 10 && binary.BigEndian.Uint32(reply[6:10]) == 0
}

// parse20 reads the reply to command20: after the header, one byte, the
// capability, a count, then that many pairs of property and value.
func parse20(reply []byte, info *Info) error {
	if !succeeded(reply) || len(reply) < 19 {
		return errReply
	}
	values := map[uint32][]byte{}
	count := binary.BigEndian.Uint32(reply[15:19])
	for rest := reply[19:]; count > 0 && len(rest) >= 8; count, rest = count-1, rest[8:] {
		values[binary.BigEndian.Uint32(rest)] = rest[4:8]
	}
	info.Manufacturer = text(values[0x105])
	model := []byte{}
	for property := uint32(0x106); property <= 0x109; property++ {
		model = append(model, values[property]...)
	}
	info.Model = text(model)
	if high, low := values[0x10b], values[0x10c]; high != nil && low != nil {
		info.Firmware = fmt.Sprintf("%d.%d.%d.%d",
			binary.BigEndian.Uint16(high), binary.BigEndian.Uint16(high[2:]),
			binary.BigEndian.Uint16(low), binary.BigEndian.Uint16(low[2:]))
	}
	return nil
}

// parse12 reads the reply to command12: after the header and a length come
// a tag (2 bytes), the version (4: the last two are the firmware), the
// specification level (2), errata (1) and the maker (4).
func parse12(reply []byte, info *Info) error {
	if !succeeded(reply) || len(reply) < 27 {
		return errReply
	}
	info.Firmware = strconv.Itoa(int(reply[18])) + "." + strconv.Itoa(int(reply[19]))
	info.Manufacturer = text(reply[23:27])
	return nil
}

// text turns the chip's bytes into text, dropping the padding and anything
// not printable.
func text(raw []byte) string {
	kept := []byte{}
	for _, b := range raw {
		if b >= ' ' && b < 0x7f {
			kept = append(kept, b)
		}
	}
	return strings.Join(strings.Fields(string(kept)), " ")
}

// notAskedNote is the note for a chip that could not be asked: what
// happened and the error, with "(run as root)" only where the system
// refused access. Other errors (a chip that stops answering, say) would not
// be helped by root, so saying so would mislead.
func notAskedNote(what string, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return what + " (run as root): " + err.Error()
	}
	return what + ": " + err.Error()
}
