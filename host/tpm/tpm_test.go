package tpm

import (
	"encoding/binary"
	"io"
	"os"
	"testing"
)

// "(run as root)" is said only where access was refused.
func TestNotAskedNote(t *testing.T) {
	refused := &os.PathError{Op: "open", Path: "/dev/tpmrm0", Err: os.ErrPermission}
	if got, want := notAskedNote("it could not be read", refused), "it could not be read (run as root): open /dev/tpmrm0: permission denied"; got != want {
		t.Errorf("refused: %q, want %q", got, want)
	}
	if got, want := notAskedNote("it could not be read", io.EOF), "it could not be read: EOF"; got != want {
		t.Errorf("EOF: %q, want %q", got, want)
	}
}

func TestParse20(t *testing.T) {
	reply := []byte{0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 8}
	for i, value := range []string{"IFX\x00", "SLB9", "670\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x07\x00\x55", "\x00\x11\xcb\x00"} {
		reply = binary.BigEndian.AppendUint32(reply, uint32(0x105+i))
		reply = append(reply, value...)
	}
	info := Info{Version: "2.0"}
	if err := parse20(reply, &info); err != nil {
		t.Fatal(err)
	}
	if want := "TPM 2.0, IFX SLB9670, firmware 7.85.17.51968"; info.String() != want {
		t.Errorf("got %q", info.String())
	}
	// A short or refused reply is an error, not a crash.
	for _, bad := range [][]byte{nil, reply[:12], {0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1}} {
		if parse20(bad, &Info{}) == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

func TestParse12(t *testing.T) {
	reply := []byte{0, 0xc4, 0, 0, 0, 29, 0, 0, 0, 0, 0, 0, 0, 15,
		0, 0x30, 1, 2, 18, 158, 0, 2, 3, 'I', 'B', 'M', 0, 0, 0}
	info := Info{Version: "1.2"}
	if err := parse12(reply, &info); err != nil || info.Manufacturer != "IBM" || info.Firmware != "18.158" {
		t.Errorf("%v %+v", err, info)
	}
}

// devinfo's list shows a TPM no driver has taken, by its firmware name.
func TestDevinfoListsTPM(t *testing.T) {
	withTPM := "nexus0\n  acpi0\n    unknown pnpinfo _HID=PNP0C31 _UID=1 _CID=none at handle=\\_SB_.PCI0.S08_.TPM_\n"
	if !devinfoListsTPM(withTPM) {
		t.Error("the TPM was not seen")
	}
	if !devinfoListsTPM("    unknown pnpinfo _HID=MSFT0101 _UID=1 _CID=none at handle=\\_SB_.TPM\n") {
		t.Error("the TPM 2.0 was not seen")
	}
	if devinfoListsTPM("    atkbdc0 <Keyboard controller (i8042)> pnpinfo _HID=PNP0303 _UID=0 _CID=none\n") {
		t.Error("a keyboard was taken for a TPM")
	}
}
