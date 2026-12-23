package scalar

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// holder has one of each type, as a record would.
type holder struct {
	Port Port `json:"port"`
	Flag Tri  `json:"flag"`
	Size Bits `json:"size"`
}

func TestWritesFormatThree(t *testing.T) {
	for _, test := range []struct {
		value holder
		want  string
	}{
		{holder{443, Yes, 2048}, `{"port":443,"flag":true,"size":2048}`},
		{holder{22, No, 0}, `{"port":22,"flag":false,"size":null}`},
		{holder{}, `{"port":null,"flag":null,"size":null}`},
	} {
		got, err := json.Marshal(test.value)
		if err != nil || string(got) != test.want {
			t.Errorf("%+v: got %s (%v), want %s", test.value, got, err, test.want)
		}
	}
}

func TestReadsEveryFormat(t *testing.T) {
	for _, test := range []struct {
		json string
		want holder
	}{
		{`{"port":443,"flag":true,"size":2048}`, holder{443, Yes, 2048}},
		{`{"port":"443","flag":"yes","size":2048}`, holder{443, Yes, 2048}}, // formats 1 and 2
		{`{"port":"22","flag":"no"}`, holder{22, No, 0}},
		{`{"flag":"on"}`, holder{0, Yes, 0}},
		{`{"flag":"off"}`, holder{0, No, 0}},
		{`{"flag":"not applicable"}`, holder{}},
		{`{"flag":"unknown","port":""}`, holder{}},
		{`{"port":null,"flag":null,"size":null}`, holder{}},
		{`{"port":"https","flag":""}`, holder{}}, // not a number: no port
		{`{"port":70000}`, holder{}},
		{`{}`, holder{}},
	} {
		var got holder
		if err := json.Unmarshal([]byte(test.json), &got); err != nil || got != test.want {
			t.Errorf("%s: got %+v (%v), want %+v", test.json, got, err, test.want)
		}
	}
	// A value that was there before is replaced, also by nothing. Called
	// directly, as another program may, the types allow for spaces.
	port, flag, size := Port(1), Yes, Bits(1)
	if err := errors.Join(port.UnmarshalJSON([]byte(" null ")), flag.UnmarshalJSON([]byte(" null ")), size.UnmarshalJSON([]byte(" null "))); err != nil ||
		port != 0 || flag != Unknown || size != 0 {
		t.Errorf("after null: %v, %v, %v (%v)", port, flag, size, err)
	}
	flag = Yes
	if err := flag.UnmarshalJSON([]byte("false")); err != nil || flag != No {
		t.Errorf("after false: %v (%v)", flag, err)
	}
	for _, damaged := range []string{"", `"44`, "4x"} {
		if err := port.UnmarshalJSON([]byte(damaged)); err == nil {
			t.Errorf("%q was read as port %d", damaged, port)
		}
	}
	for _, bad := range []string{`{"flag":3}`, `{"port":[1]}`, `{"size":"big"}`} {
		var got holder
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("%s was read as %+v", bad, got)
		}
	}
}

func TestHelpers(t *testing.T) {
	if Of(true) != Yes || Of(false) != No || (Tri(0)) != Unknown {
		t.Error("Of, or the zero value, is wrong")
	}
	if !Yes.IsYes() || Unknown.IsYes() || Unknown.IsNo() || !No.IsNo() {
		t.Error("IsYes or IsNo is wrong")
	}
	if Yes.YesNo() != "yes" || No.YesNo() != "no" || Unknown.YesNo() != "unknown" || Yes.OnOff() != "on" || No.OnOff() != "off" || Unknown.OnOff() != "unknown" {
		t.Error("a word is wrong")
	}
	if Port(443).String() != "443" || Port(0).String() != "" || ParsePort(" 80 ") != 80 || ParsePort("0") != 0 || ParsePort("x") != 0 {
		t.Error("Port is wrong")
	}
}

// Whatever is written is read back as the same value.
func FuzzRoundTrip(f *testing.F) {
	f.Add(443, int8(2), 2048)
	f.Add(0, int8(0), 0)
	f.Fuzz(func(t *testing.T, port int, flag int8, size int) {
		in := holder{ParsePort(Port(port).String()), Tri(flag % 3), Bits(size)}
		if in.Flag < 0 {
			in.Flag = Unknown
		}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out holder
		if err := json.Unmarshal(data, &out); err != nil || out != in {
			t.Fatalf("%+v written as %s, read as %+v (%v)", in, data, out, err)
		}
	})
}

// Anything at all may be in a file: reading must not panic.
func FuzzRead(f *testing.F) {
	f.Add(`{"port":"22","flag":"yes","size":1}`)
	f.Fuzz(func(t *testing.T, text string) {
		var h holder
		_ = json.Unmarshal([]byte(text), &h)
	})
}

// A length of time is written to the millisecond, with no rounding noise.
func TestSeconds(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                          "0",
		2119 * time.Millisecond:    "2.119", // Duration.Seconds gives 2.1189999999999998
		2118600 * time.Microsecond: "2.119",
		90 * time.Second:           "90",
	} {
		if got, err := json.Marshal(Seconds(d)); err != nil || string(got) != want {
			t.Errorf("%v: %s, %v; want %s", d, got, err, want)
		}
	}
}
