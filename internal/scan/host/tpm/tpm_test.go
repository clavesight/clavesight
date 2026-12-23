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

// reply20 is a TPM 2.0's answer that says it holds so many properties.
func reply20(count byte) []byte {
	reply := []byte{0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, count}
	for i, value := range []string{"IFX\x00", "SLB9", "670\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x00\x00\x00", "\x00\x07\x00\x55", "\x00\x11\xcb\x00"} {
		reply = binary.BigEndian.AppendUint32(reply, uint32(0x105+i))
		reply = append(reply, value...)
	}
	return reply
}

// Only the properties the chip counts are read, the firmware needs both of
// its halves, and an answer that says it failed is not read.
func TestParsePartOfAnAnswer(t *testing.T) {
	for count, want := range map[byte]string{0: "TPM 2.0", 1: "TPM 2.0, IFX", 2: "TPM 2.0, IFX SLB9", 7: "TPM 2.0, IFX SLB9670"} {
		info := Info{Version: "2.0"}
		if err := parse20(reply20(count), &info); err != nil || info.String() != want {
			t.Errorf("%d properties: %v %q, want %q", count, err, info.String(), want)
		}
	}
	noFirst := append(reply20(6)[:19+6*8], reply20(8)[19+7*8:]...) // the second half alone
	noFirst[18] = 7
	info := Info{Version: "2.0"}
	if err := parse20(noFirst, &info); err != nil || info.Firmware != "" {
		t.Errorf("half a firmware version: %v %+v", err, info)
	}
	failed := reply20(8)
	failed[9] = 1
	if parse20(failed, &Info{}) == nil {
		t.Error("a TPM 2.0's failure was read")
	}
	old := []byte{0, 0xc4, 0, 0, 0, 29, 0, 0, 0, 0, 0, 0, 0, 15, 0, 0x30, 1, 2, 18, 158, 0, 2, 3, 'I', 'B', 'M', 0x7f}
	if err := parse12(old, &info); err != nil || info.Manufacturer != "IBM" {
		t.Errorf("a TPM 1.2: %v %+v", err, info)
	}
	if parse12(old[:26], &Info{}) == nil {
		t.Error("a short answer was read")
	}
	old[9] = 1
	if parse12(old, &Info{}) == nil {
		t.Error("a TPM 1.2's failure was read")
	}
	if !devinfoListsTPM("unknown pnpinfo _HID=ACME0001 _UID=1 _CID=MSFT0101 at handle=x") {
		t.Error("a TPM known by its second name was not seen")
	}
}
